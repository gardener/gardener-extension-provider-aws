// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package client_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/gardener/gardener/extensions/pkg/util"
	v1beta1helper "github.com/gardener/gardener/pkg/api/core/v1beta1/helper"
	gardencorev1beta1 "github.com/gardener/gardener/pkg/apis/core/v1beta1"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/gardener/gardener-extension-provider-aws/pkg/apis/aws/helper"
	awsclient "github.com/gardener/gardener-extension-provider-aws/pkg/aws/client"
)

// roundTripFunc lets us stub the S3 HTTP transport so CreateBucket's error mapping
// can be exercised without reaching AWS.
type roundTripFunc func(req *http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func newS3ClientWithResponse(statusCode int, body string) s3.Client {
	httpClient := &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: statusCode,
				Header:     http.Header{"Content-Type": []string{"application/xml"}},
				Body:       io.NopCloser(strings.NewReader(body)),
			}, nil
		}),
	}

	return *s3.New(s3.Options{
		Region:      "eu-west-1",
		Credentials: aws.AnonymousCredentials{},
		HTTPClient:  httpClient,
		// Avoid retrying the error response so the test stays fast and deterministic.
		RetryMaxAttempts: 1,
	})
}

type response struct {
	statusCode int
	body       string
}

// newS3ClientWithResponses returns an S3 client whose HTTP transport serves each
// entry in responses in order. Once the list is exhausted every subsequent call
// returns the last entry, so tests don't have to enumerate every possible
// follow-up request.
func newS3ClientWithResponses(responses []response) (s3.Client, *atomic.Int32) {
	var callCount atomic.Int32
	httpClient := &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			idx := int(callCount.Add(1)) - 1
			if idx >= len(responses) {
				idx = len(responses) - 1
			}
			r := responses[idx]
			return &http.Response{
				StatusCode: r.statusCode,
				Header:     http.Header{"Content-Type": []string{"application/xml"}},
				Body:       io.NopCloser(strings.NewReader(r.body)),
			}, nil
		}),
	}
	return *s3.New(s3.Options{
		Region:           "eu-west-1",
		Credentials:      aws.AnonymousCredentials{},
		HTTPClient:       httpClient,
		RetryMaxAttempts: 1,
	}), &callCount
}

var _ = Describe("DeleteBucketIfExists", func() {
	var ctx context.Context

	BeforeEach(func() {
		ctx = context.Background()
	})

	Context("non-versioned bucket", func() {
		It("should succeed when the bucket does not exist", func() {
			body := `<?xml version="1.0" encoding="UTF-8"?>` +
				`<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist.</Message></Error>`
			c := &awsclient.Client{S3: newS3ClientWithResponse(http.StatusNotFound, body)}

			Expect(c.DeleteBucketIfExists(ctx, "test-bucket", "")).To(Succeed())
		})

		It("should succeed when the bucket is already empty", func() {
			// DeleteBucket returns 204 No Content on success.
			c := &awsclient.Client{S3: newS3ClientWithResponse(http.StatusNoContent, "")}

			Expect(c.DeleteBucketIfExists(ctx, "test-bucket", "")).To(Succeed())
		})

		It("should return an error immediately when objects are protected by object lock", func() {
			// Request sequence:
			//   1. DeleteBucket          → 409 BucketNotEmpty
			//   2. GetBucketVersioning   → 200 (versioning not enabled)
			//   3. ListObjectsV2         → 200 one object
			//   4. DeleteObjects         → 200 with per-object AccessDenied error (object lock)
			s3Client, callCount := newS3ClientWithResponses([]response{
				{
					http.StatusConflict,
					`<?xml version="1.0" encoding="UTF-8"?>` +
						`<Error><Code>BucketNotEmpty</Code><Message>The bucket you tried to delete is not empty.</Message></Error>`,
				},
				{
					http.StatusOK,
					`<?xml version="1.0" encoding="UTF-8"?><VersioningConfiguration/>`,
				},
				{
					http.StatusOK,
					`<?xml version="1.0" encoding="UTF-8"?>` +
						`<ListBucketResult>` +
						`<IsTruncated>false</IsTruncated>` +
						`<Contents><Key>backup/snapshot-1</Key></Contents>` +
						`</ListBucketResult>`,
				},
				{
					http.StatusOK,
					`<?xml version="1.0" encoding="UTF-8"?>` +
						`<DeleteResult>` +
						`<Error><Key>backup/snapshot-1</Key><Code>AccessDenied</Code>` +
						`<Message>Access Denied</Message></Error>` +
						`</DeleteResult>`,
				},
			})
			c := &awsclient.Client{S3: s3Client}

			err := c.DeleteBucketIfExists(ctx, "test-bucket", "")
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("backup/snapshot-1"))
			Expect(err.Error()).To(ContainSubstring("AccessDenied"))
			// Must not recurse: exactly 4 HTTP calls expected.
			Expect(callCount.Load()).To(BeNumerically("==", 4))
		})
	})

	Context("versioned bucket", func() {
		It("should return an error immediately when object versions are protected by object lock", func() {
			// Request sequence:
			//   1. DeleteBucket          → 409 BucketNotEmpty
			//   2. GetBucketVersioning   → 200 Enabled
			//   3. ListObjectVersions    → 200 one version
			//   4. DeleteObjects (versions) → 200 with per-object error
			s3Client, callCount := newS3ClientWithResponses([]response{
				{
					http.StatusConflict,
					`<?xml version="1.0" encoding="UTF-8"?>` +
						`<Error><Code>BucketNotEmpty</Code><Message>The bucket you tried to delete is not empty.</Message></Error>`,
				},
				{
					http.StatusOK,
					`<?xml version="1.0" encoding="UTF-8"?>` +
						`<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>`,
				},
				{
					http.StatusOK,
					`<?xml version="1.0" encoding="UTF-8"?>` +
						`<ListVersionsResult>` +
						`<IsTruncated>false</IsTruncated>` +
						`<Version><Key>backup/snapshot-1</Key><VersionId>v1</VersionId></Version>` +
						`</ListVersionsResult>`,
				},
				{
					http.StatusOK,
					`<?xml version="1.0" encoding="UTF-8"?>` +
						`<DeleteResult>` +
						`<Error><Key>backup/snapshot-1</Key><Code>ObjectLockInvalidHeaders</Code>` +
						`<Message>Object lock is configured for this key.</Message></Error>` +
						`</DeleteResult>`,
				},
			})
			c := &awsclient.Client{S3: s3Client}

			err := c.DeleteBucketIfExists(ctx, "test-bucket", "")
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("backup/snapshot-1"))
			Expect(err.Error()).To(ContainSubstring("ObjectLockInvalidHeaders"))
			// Must not recurse: exactly 4 HTTP calls expected.
			Expect(callCount.Load()).To(BeNumerically("==", 4))
		})
	})
})

var _ = Describe("CreateBucket", func() {
	var ctx context.Context

	BeforeEach(func() {
		ctx = context.Background()
	})

	Context("when the bucket is already owned by another AWS account", func() {
		It("should return an error classified as ErrorConfigurationProblem", func() {
			// S3 signals a name taken in a foreign account with a 409 BucketAlreadyExists.
			body := `<?xml version="1.0" encoding="UTF-8"?>` +
				`<Error><Code>BucketAlreadyExists</Code>` +
				`<Message>The requested bucket name is not available.</Message></Error>`
			c := &awsclient.Client{S3: newS3ClientWithResponse(http.StatusConflict, body)}

			err := c.CreateBucket(ctx, "some-bucket", "eu-west-1", "123456789012", false)
			Expect(err).To(HaveOccurred())

			// Run the error through the same classification the actuator uses.
			determined := util.DetermineError(err, helper.KnownCodes)
			Expect(v1beta1helper.ExtractErrorCodes(determined)).To(ContainElement(gardencorev1beta1.ErrorConfigurationProblem))
		})
	})
})

// newEC2ClientWithResponses returns an EC2 client whose HTTP transport serves each entry in
// responses in order and records the form-encoded body of every request.
func newEC2ClientWithResponses(responses []string) (ec2.Client, func() []url.Values) {
	var (
		mu       sync.Mutex
		requests []url.Values
	)
	httpClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			body, err := io.ReadAll(req.Body)
			if err != nil {
				return nil, err
			}
			values, err := url.ParseQuery(string(body))
			if err != nil {
				return nil, err
			}
			mu.Lock()
			defer mu.Unlock()
			requests = append(requests, values)
			idx := len(requests) - 1
			if idx >= len(responses) {
				return nil, fmt.Errorf("unexpected request #%d", idx+1)
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"text/xml"}},
				Body:       io.NopCloser(strings.NewReader(responses[idx])),
			}, nil
		}),
	}
	client := *ec2.New(ec2.Options{
		Region:           "eu-central-1",
		Credentials:      aws.AnonymousCredentials{},
		HTTPClient:       httpClient,
		RetryMaxAttempts: 1,
	})
	return client, func() []url.Values {
		mu.Lock()
		defer mu.Unlock()
		return append([]url.Values(nil), requests...)
	}
}

func describeNatGatewaysPage(nextToken string, gateways ...string) string {
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="UTF-8"?>`)
	sb.WriteString(`<DescribeNatGatewaysResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">`)
	sb.WriteString(`<requestId>req</requestId><natGatewaySet>`)
	sb.WriteString(strings.Join(gateways, ""))
	sb.WriteString(`</natGatewaySet>`)
	if nextToken != "" {
		sb.WriteString(`<nextToken>` + nextToken + `</nextToken>`)
	}
	sb.WriteString(`</DescribeNatGatewaysResponse>`)
	return sb.String()
}

func natGatewayItem(id, allocationID string) string {
	address := ""
	if allocationID != "" {
		address = `<item><allocationId>` + allocationID + `</allocationId><publicIp>1.2.3.4</publicIp></item>`
	}
	return `<item><natGatewayId>` + id + `</natGatewayId><state>available</state>` +
		`<subnetId>subnet-1</subnetId><vpcId>vpc-1</vpcId>` +
		`<natGatewayAddressSet>` + address + `</natGatewayAddressSet></item>`
}

var _ = Describe("NAT gateway pagination", func() {
	var (
		ctx context.Context
		// AWS applies filters per page, so a page may contain only some (or none) of the
		// matching NAT gateways while still returning a NextToken.
		pages []string
	)

	BeforeEach(func() {
		ctx = context.Background()
		pages = []string{
			describeNatGatewaysPage("token-1", natGatewayItem("nat-b", "eipalloc-b")),
			describeNatGatewaysPage("token-2"),
			describeNatGatewaysPage("",
				natGatewayItem("nat-a", "eipalloc-a"),
				natGatewayItem("nat-c", "eipalloc-c"),
				natGatewayItem("nat-private", ""),
			),
		}
	})

	expectPaginatedRequests := func(requests []url.Values) {
		Expect(requests).To(HaveLen(3))
		Expect(requests[0].Has("NextToken")).To(BeFalse())
		Expect(requests[1].Get("NextToken")).To(Equal("token-1"))
		Expect(requests[2].Get("NextToken")).To(Equal("token-2"))
	}

	It("GetNATGatewayAddressAllocations should collect allocation IDs from all pages", func() {
		ec2Client, requests := newEC2ClientWithResponses(pages)
		c := &awsclient.Client{EC2: ec2Client}

		allocationIDs, err := c.GetNATGatewayAddressAllocations(ctx, "shoot--foo--bar")
		Expect(err).NotTo(HaveOccurred())
		Expect(allocationIDs.UnsortedList()).To(ConsistOf("eipalloc-a", "eipalloc-b", "eipalloc-c"))
		expectPaginatedRequests(requests())
	})

	It("FindNATGateways should return NAT gateways from all pages", func() {
		ec2Client, requests := newEC2ClientWithResponses(pages)
		c := &awsclient.Client{EC2: ec2Client}

		gateways, err := c.FindNATGateways(ctx, []ec2types.Filter{{Name: aws.String("vpc-id"), Values: []string{"vpc-1"}}})
		Expect(err).NotTo(HaveOccurred())
		var ids []string
		for _, gw := range gateways {
			ids = append(ids, gw.NATGatewayId)
		}
		Expect(ids).To(ConsistOf("nat-a", "nat-b", "nat-c", "nat-private"))
		expectPaginatedRequests(requests())
	})
})

// ec2Page builds an EC2 query API response for the given operation whose result set contains the given items.
func ec2Page(operation, setName, nextToken string, items ...string) string {
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="UTF-8"?>`)
	sb.WriteString(`<` + operation + `Response xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><requestId>req</requestId>`)
	sb.WriteString(`<` + setName + `>` + strings.Join(items, "") + `</` + setName + `>`)
	if nextToken != "" {
		sb.WriteString(`<nextToken>` + nextToken + `</nextToken>`)
	}
	sb.WriteString(`</` + operation + `Response>`)
	return sb.String()
}

// fakePager serves pre-defined pages and fails with err once all pages have been served.
type fakePager struct {
	pages [][]string
	err   error
	calls int
}

func (f *fakePager) HasMorePages() bool {
	return f.calls < len(f.pages) || (f.err != nil && f.calls == len(f.pages))
}

func (f *fakePager) NextPage(_ context.Context, _ ...func(*struct{})) ([]string, error) {
	defer func() { f.calls++ }()
	if f.calls == len(f.pages) {
		return nil, f.err
	}
	return f.pages[f.calls], nil
}

var _ = Describe("Describe pagination", func() {
	var ctx context.Context

	BeforeEach(func() {
		ctx = context.Background()
	})

	Describe("CollectPages", func() {
		identity := func(page []string) []string { return page }

		It("should collect the items of all pages", func() {
			p := &fakePager{pages: [][]string{{"a"}, {}, {"b", "c"}}}

			items, err := awsclient.CollectPages(ctx, p, identity)
			Expect(err).NotTo(HaveOccurred())
			Expect(items).To(Equal([]string{"a", "b", "c"}))
			Expect(p.calls).To(Equal(3))
		})

		It("should return the error of a failing page", func() {
			p := &fakePager{pages: [][]string{{"a"}}, err: fmt.Errorf("boom")}

			items, err := awsclient.CollectPages(ctx, p, identity)
			Expect(err).To(MatchError("boom"))
			Expect(items).To(BeNil())
		})
	})

	It("FindSubnets should return subnets from all pages", func() {
		subnet := func(id string) string {
			return `<item><subnetId>` + id + `</subnetId><vpcId>vpc-1</vpcId><availabilityZone>eu-central-1a</availabilityZone></item>`
		}
		ec2Client, requests := newEC2ClientWithResponses([]string{
			ec2Page("DescribeSubnets", "subnetSet", "token-1", subnet("subnet-a")),
			ec2Page("DescribeSubnets", "subnetSet", "token-2"),
			ec2Page("DescribeSubnets", "subnetSet", "", subnet("subnet-b")),
		})
		c := &awsclient.Client{EC2: ec2Client}

		subnets, err := c.FindSubnets(ctx, []ec2types.Filter{{Name: aws.String("vpc-id"), Values: []string{"vpc-1"}}})
		Expect(err).NotTo(HaveOccurred())
		var ids []string
		for _, s := range subnets {
			ids = append(ids, s.SubnetId)
		}
		Expect(ids).To(ConsistOf("subnet-a", "subnet-b"))
		Expect(requests()).To(HaveLen(3))
		Expect(requests()[1].Get("NextToken")).To(Equal("token-1"))
		Expect(requests()[2].Get("NextToken")).To(Equal("token-2"))
	})

	It("GetRouteTableAssociationIDs should return associations from all pages", func() {
		routeTable := func(id, associationID string) string {
			return `<item><routeTableId>` + id + `</routeTableId><vpcId>vpc-1</vpcId><associationSet><item>` +
				`<routeTableAssociationId>` + associationID + `</routeTableAssociationId><subnetId>subnet-1</subnetId>` +
				`</item></associationSet></item>`
		}
		ec2Client, requests := newEC2ClientWithResponses([]string{
			ec2Page("DescribeRouteTables", "routeTableSet", "token-1"),
			ec2Page("DescribeRouteTables", "routeTableSet", "", routeTable("rtb-a", "rtbassoc-a"), routeTable("rtb-b", "rtbassoc-b")),
		})
		c := &awsclient.Client{EC2: ec2Client}

		ids, err := c.GetRouteTableAssociationIDs(ctx, "vpc-1", []string{"subnet-1"})
		Expect(err).NotTo(HaveOccurred())
		Expect(ids).To(ConsistOf("rtbassoc-a", "rtbassoc-b"))
		Expect(requests()).To(HaveLen(2))
		Expect(requests()[1].Get("NextToken")).To(Equal("token-1"))
	})

	It("GetIPv6CIDRReservations should follow NextToken", func() {
		reservation := func(cidr string) string {
			return `<item><cidr>` + cidr + `</cidr><subnetId>subnet-1</subnetId></item>`
		}
		ec2Client, requests := newEC2ClientWithResponses([]string{
			ec2Page("GetSubnetCidrReservations", "subnetIpv6CidrReservationSet", "token-1", reservation("2001:db8::/80")),
			ec2Page("GetSubnetCidrReservations", "subnetIpv6CidrReservationSet", "", reservation("2001:db8:0:1::/80")),
		})
		c := &awsclient.Client{EC2: ec2Client}

		cidrs, err := c.GetIPv6CIDRReservations(ctx, &awsclient.Subnet{SubnetId: "subnet-1"})
		Expect(err).NotTo(HaveOccurred())
		Expect(cidrs).To(Equal([]string{"2001:db8::/80", "2001:db8:0:1::/80"}))
		Expect(requests()).To(HaveLen(2))
		Expect(requests()[0].Has("NextToken")).To(BeFalse())
		Expect(requests()[1].Get("NextToken")).To(Equal("token-1"))
	})
})
