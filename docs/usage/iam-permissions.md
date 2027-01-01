# Least-privilege IAM permissions for AWS shoots

This page describes the minimal AWS IAM permissions that the shoot credentials (the `Secret` or `WorkloadIdentity` referenced by the shoot's `CredentialsBinding`) need.
It is a tighter alternative to the policy in [Using the AWS provider extension](usage.md#permissions), which grants `ec2:*`, `elasticloadbalancing:*` and `autoscaling:*`.

> [!WARNING]
> This policy was derived from the AWS API calls in the code of the components listed below, and has not yet been verified end-to-end.
> Test it in a non-productive account before using it, and check CloudTrail for `AccessDenied` or `UnauthorizedOperation` errors.

## Components using the shoot credentials

All of these run in the shoot's control plane namespace in the seed.

| Component | Version checked |
|---|---|
| gardener-extension-provider-aws (Infrastructure, Bastion) | this repo |
| machine-controller-manager-provider-aws (MCM) | MCM 0.63.2 |
| cloud-controller-manager (CCM) | v1.33.4 – v1.36.2 |
| aws-load-balancer-controller (LBC, opt-in) | v3.7.1 |
| aws-ebs-csi-driver (controller) | v1.69.0 |
| aws-custom-route-controller (opt-in) | v0.18.0 |
| aws-ipam-controller (opt-in, dual-stack) | v0.12.0 |

Not covered here, because they use other credentials:

- **Backups** (`BackupBucket`, `BackupEntry`, etcd-backup-restore) use the Seed's backup credentials. See [Backup configuration](../operations/operations.md#backup-configuration).
- **DNS records** use the DNS provider's credentials.

## Notes on the policy

- **No `autoscaling:*`.** Gardener does not use Auto Scaling groups. The cluster-autoscaler scales worker pools through the machine-controller-manager.
- **No IAM managed-policy actions.** The extension gives the node role an inline policy (`iam:PutRolePolicy`).
  `iam:CreatePolicy`, `iam:AttachRolePolicy`, `iam:GetPolicy` and the other managed-policy actions are not needed.
  `iam:DetachRolePolicy` and `iam:ListAttachedRolePolicies` are still needed to detach managed policies that users attached to the node role themselves, see [Cleanup of out-of-band IAM role attachments](usage.md#cleanup-of-out-of-band-iam-role-attachments-on-shoot-deletion).
- **IAM actions are scoped to the node role.** The extension only manages roles and instance profiles named `<shoot-namespace>-<uuid8>-nodes` (older shoots: `<shoot-namespace>-nodes`).
  `iam:PassRole` applies to all roles, because worker pools can use a custom `iamInstanceProfile`, but it is restricted to EC2 with `iam:PassedToService`.
- **CCM does not manage routes.** It runs with `--configure-cloud-routes=false`, so it does not need `ec2:ModifyInstanceAttribute`.
  `ec2:CreateRoute` and `ec2:DeleteRoute` are still needed by the extension and the custom-route-controller.
  The upstream CCM documentation also lists EBS and KMS actions; current CCM versions no longer call them, EBS volumes are handled by the CSI driver.

## Actions by component

**Extension, Infrastructure controller:**
EC2 `AllocateAddress`, `AssociateDhcpOptions`, `AssociateRouteTable`, `AssociateSubnetCidrBlock`, `AssociateVpcCidrBlock`, `AttachInternetGateway`, `AuthorizeSecurityGroupEgress/Ingress`,
`CreateDhcpOptions`, `CreateEgressOnlyInternetGateway`, `CreateInternetGateway`, `CreateNatGateway`, `CreateRoute`, `CreateRouteTable`, `CreateSecurityGroup`, `CreateSubnet`,
`CreateSubnetCidrReservation`, `CreateTags`, `CreateVpc`, `CreateVpcEndpoint`, `Delete*` counterparts (incl. `DeleteKeyPair`, `DeleteVpcEndpoints`, `DeleteTags`), `DetachInternetGateway`,
`DisassociateRouteTable`, `ImportKeyPair`, `ModifySubnetAttribute`, `ModifyVpcAttribute`, `ModifyVpcEndpoint`, `ReleaseAddress`, `RevokeSecurityGroupEgress/Ingress`, and the `Describe*`/`Get*` calls listed in the policy below.
IAM: the 16 node role and instance profile actions in the policy. When the shoot is deleted, it also deletes leftover load balancers: `DescribeLoadBalancers`, `DescribeTags`, `DeleteLoadBalancer`, `DescribeTargetGroups`, `DeleteTargetGroup`.

**Extension, Bastion controller:** EC2 `RunInstances`, `TerminateInstances`, plus security group, subnet and instance calls already listed above.

**Machine-controller-manager (MCM):** EC2 `RunInstances`, `TerminateInstances`, `DescribeInstances`, `DescribeImages`, `ModifyNetworkInterfaceAttribute` (to disable the source/destination check),
`CreateTags` (instances, volumes and network interfaces are tagged on creation), and `iam:PassRole` for the instance profile.

**Cloud-controller-manager (CCM), service and node controllers:**
EC2 `DescribeAvailabilityZones`, `DescribeInstances`, `DescribeInstanceTopology`, `DescribeNetworkInterfaces`, `DescribeRouteTables`, `DescribeSecurityGroups`, `DescribeSubnets`, `DescribeVpcs`,
`CreateSecurityGroup`, `DeleteSecurityGroup`, `AuthorizeSecurityGroupIngress`, `RevokeSecurityGroupIngress`, `CreateTags`, `DeleteTags`.
Elastic Load Balancing (Classic and Network Load Balancers): see the policy below. Plus `iam:CreateServiceLinkedRole`, which AWS needs for the first load balancer in an account.

**EBS CSI driver, controller:** the actions of the upstream example policy, without its tag conditions (statement `EC2VolumesEBSCSI`). See [Restricting the policy further](#restricting-the-policy-further).

**AWS Load Balancer Controller (LBC, opt-in):** the actions of the upstream `iam_policy.json`. Those not already in the base policy are in the optional `AWSLoadBalancerController` statement.

**aws-custom-route-controller (opt-in):** `ec2:DescribeInstances`, `DescribeRouteTables`, `CreateRoute`, `DeleteRoute`.

**aws-ipam-controller (opt-in, dual-stack):** `ec2:DescribeNetworkInterfaces`.

## Base policy

Required for every shoot. In other partitions, replace `arn:aws:` with the partition's prefix, for example `arn:aws-cn:`.

> [!NOTE]
> AWS limits the size of IAM policies (not counting whitespace): 6,144 characters per [customer managed policy](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_managed-vs-inline.html),
> and for inline policies 2,048 per user, 5,120 per group and 10,240 per role.
> The base policy has about 4,800 characters; together with all optional statements it has about 6,800.
> Therefore, create the base policy and the optional statements as separate customer managed policies, and attach all of them to the user or role of the shoot credentials.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "EC2ReadOnly",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeAddresses", "ec2:DescribeAvailabilityZones", "ec2:DescribeDhcpOptions",
        "ec2:DescribeEgressOnlyInternetGateways", "ec2:DescribeImages", "ec2:DescribeInstanceTopology",
        "ec2:DescribeInstanceTypes", "ec2:DescribeInstances", "ec2:DescribeInternetGateways", "ec2:DescribeKeyPairs",
        "ec2:DescribeNatGateways", "ec2:DescribeNetworkInterfaces", "ec2:DescribeRouteTables",
        "ec2:DescribeSecurityGroups", "ec2:DescribeSnapshots", "ec2:DescribeSubnets", "ec2:DescribeTags",
        "ec2:DescribeVolumes", "ec2:DescribeVolumesModifications", "ec2:DescribeVolumeStatus",
        "ec2:DescribeVpcAttribute", "ec2:DescribeVpcEndpoints", "ec2:DescribeVpcs", "ec2:GetSubnetCidrReservations"
      ],
      "Resource": "*"
    },
    {
      "Sid": "EC2NetworkInfrastructure",
      "Effect": "Allow",
      "Action": [
        "ec2:AllocateAddress", "ec2:AssociateDhcpOptions", "ec2:AssociateRouteTable", "ec2:AssociateSubnetCidrBlock",
        "ec2:AssociateVpcCidrBlock", "ec2:AttachInternetGateway", "ec2:AuthorizeSecurityGroupEgress",
        "ec2:AuthorizeSecurityGroupIngress", "ec2:CreateDhcpOptions", "ec2:CreateEgressOnlyInternetGateway",
        "ec2:CreateInternetGateway", "ec2:CreateNatGateway", "ec2:CreateRoute", "ec2:CreateRouteTable",
        "ec2:CreateSecurityGroup", "ec2:CreateSubnet", "ec2:CreateSubnetCidrReservation", "ec2:CreateTags",
        "ec2:CreateVpc", "ec2:CreateVpcEndpoint", "ec2:DeleteDhcpOptions", "ec2:DeleteEgressOnlyInternetGateway",
        "ec2:DeleteInternetGateway", "ec2:DeleteKeyPair", "ec2:DeleteNatGateway", "ec2:DeleteRoute",
        "ec2:DeleteRouteTable", "ec2:DeleteSecurityGroup", "ec2:DeleteSubnet", "ec2:DeleteTags", "ec2:DeleteVpc",
        "ec2:DeleteVpcEndpoints", "ec2:DetachInternetGateway", "ec2:DisassociateRouteTable", "ec2:ImportKeyPair",
        "ec2:ModifySubnetAttribute", "ec2:ModifyVpcAttribute", "ec2:ModifyVpcEndpoint", "ec2:ReleaseAddress",
        "ec2:RevokeSecurityGroupEgress", "ec2:RevokeSecurityGroupIngress"
      ],
      "Resource": "*"
    },
    {
      "Sid": "EC2InstancesMCMAndBastion",
      "Effect": "Allow",
      "Action": ["ec2:RunInstances", "ec2:TerminateInstances", "ec2:ModifyNetworkInterfaceAttribute"],
      "Resource": "*"
    },
    {
      "Sid": "EC2VolumesEBSCSI",
      "Effect": "Allow",
      "Action": [
        "ec2:AttachVolume", "ec2:DetachVolume", "ec2:CreateVolume", "ec2:DeleteVolume", "ec2:ModifyVolume",
        "ec2:CreateSnapshot", "ec2:DeleteSnapshot", "ec2:LockSnapshot", "ec2:EnableFastSnapshotRestores", "ec2:CopyVolumes"
      ],
      "Resource": "*"
    },
    {
      "Sid": "ELBCloudControllerManagerAndCleanup",
      "Effect": "Allow",
      "Action": [
        "elasticloadbalancing:AddTags", "elasticloadbalancing:ApplySecurityGroupsToLoadBalancer",
        "elasticloadbalancing:AttachLoadBalancerToSubnets", "elasticloadbalancing:ConfigureHealthCheck",
        "elasticloadbalancing:CreateListener", "elasticloadbalancing:CreateLoadBalancer",
        "elasticloadbalancing:CreateLoadBalancerListeners", "elasticloadbalancing:CreateLoadBalancerPolicy",
        "elasticloadbalancing:CreateTargetGroup", "elasticloadbalancing:DeleteListener",
        "elasticloadbalancing:DeleteLoadBalancer", "elasticloadbalancing:DeleteLoadBalancerListeners",
        "elasticloadbalancing:DeleteTargetGroup", "elasticloadbalancing:DeregisterInstancesFromLoadBalancer",
        "elasticloadbalancing:DeregisterTargets", "elasticloadbalancing:DescribeListeners",
        "elasticloadbalancing:DescribeLoadBalancerAttributes", "elasticloadbalancing:DescribeLoadBalancerPolicies",
        "elasticloadbalancing:DescribeLoadBalancers", "elasticloadbalancing:DescribeTags",
        "elasticloadbalancing:DescribeTargetGroupAttributes", "elasticloadbalancing:DescribeTargetGroups",
        "elasticloadbalancing:DescribeTargetHealth", "elasticloadbalancing:DetachLoadBalancerFromSubnets",
        "elasticloadbalancing:ModifyListener", "elasticloadbalancing:ModifyLoadBalancerAttributes",
        "elasticloadbalancing:ModifyTargetGroup", "elasticloadbalancing:ModifyTargetGroupAttributes",
        "elasticloadbalancing:RegisterInstancesWithLoadBalancer", "elasticloadbalancing:RegisterTargets",
        "elasticloadbalancing:SetLoadBalancerPoliciesForBackendServer",
        "elasticloadbalancing:SetLoadBalancerPoliciesOfListener", "elasticloadbalancing:SetSecurityGroups"
      ],
      "Resource": "*"
    },
    {
      "Sid": "IAMNodeRoleAndInstanceProfile",
      "Effect": "Allow",
      "Action": [
        "iam:AddRoleToInstanceProfile", "iam:CreateInstanceProfile", "iam:CreateRole", "iam:DeleteInstanceProfile",
        "iam:DeleteRole", "iam:DeleteRolePolicy", "iam:DetachRolePolicy", "iam:GetInstanceProfile", "iam:GetRole",
        "iam:GetRolePolicy", "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole", "iam:ListRolePolicies",
        "iam:PutRolePolicy", "iam:RemoveRoleFromInstanceProfile", "iam:UpdateAssumeRolePolicy"
      ],
      "Resource": [
        "arn:aws:iam::*:role/shoot--*-nodes",
        "arn:aws:iam::*:instance-profile/shoot--*-nodes"
      ]
    },
    {
      "Sid": "PassRoleToEC2",
      "Effect": "Allow",
      "Action": "iam:PassRole",
      "Resource": "*",
      "Condition": {"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}}
    },
    {
      "Sid": "ELBServiceLinkedRole",
      "Effect": "Allow",
      "Action": "iam:CreateServiceLinkedRole",
      "Resource": "*",
      "Condition": {"StringEquals": {"iam:AWSServiceName": "elasticloadbalancing.amazonaws.com"}}
    }
  ]
}
```

## Optional statements

Add the statements for the features you use, preferably as a separate customer managed policy (see the size limits above). A policy document has the form `{"Version": "2012-10-17", "Statement": [ ... ]}`.

**AWS Load Balancer Controller** (`loadBalancerController.enabled: true` in the `ControlPlaneConfig`):

```json
{
  "Sid": "AWSLoadBalancerController",
  "Effect": "Allow",
  "Action": [
    "ec2:DescribeAccountAttributes", "ec2:DescribeVpcPeeringConnections", "ec2:DescribeCoipPools",
    "ec2:GetCoipPoolUsage", "ec2:GetSecurityGroupsForVpc", "ec2:ValidateSecurityGroupQuotasForInterface",
    "ec2:DescribeIpamPools",
    "elasticloadbalancing:CreateRule", "elasticloadbalancing:DeleteRule", "elasticloadbalancing:ModifyRule",
    "elasticloadbalancing:SetRulePriorities", "elasticloadbalancing:RemoveTags", "elasticloadbalancing:SetIpAddressType",
    "elasticloadbalancing:SetSubnets", "elasticloadbalancing:SetWebAcl", "elasticloadbalancing:AddListenerCertificates",
    "elasticloadbalancing:RemoveListenerCertificates", "elasticloadbalancing:DescribeListenerCertificates",
    "elasticloadbalancing:DescribeSSLPolicies", "elasticloadbalancing:DescribeRules",
    "elasticloadbalancing:DescribeTrustStores", "elasticloadbalancing:DescribeListenerAttributes",
    "elasticloadbalancing:ModifyListenerAttributes", "elasticloadbalancing:DescribeCapacityReservation",
    "elasticloadbalancing:ModifyCapacityReservation", "elasticloadbalancing:ModifyIpPools",
    "cognito-idp:DescribeUserPoolClient", "acm:ListCertificates", "acm:DescribeCertificate",
    "iam:ListServerCertificates", "iam:GetServerCertificate",
    "waf-regional:GetWebACL", "waf-regional:GetWebACLForResource", "waf-regional:AssociateWebACL", "waf-regional:DisassociateWebACL",
    "wafv2:GetWebACL", "wafv2:GetWebACLForResource", "wafv2:AssociateWebACL", "wafv2:DisassociateWebACL",
    "shield:GetSubscriptionState", "shield:DescribeProtection", "shield:CreateProtection", "shield:DeleteProtection"
  ],
  "Resource": "*"
}
```

**Elastic File System** (`elasticFileSystem` in the `InfrastructureConfig`). The extension creates and deletes the file system and its mount targets:
`elasticfilesystem:CreateFileSystem`, `DeleteFileSystem`, `DescribeFileSystems`, `CreateMountTarget`, `DeleteMountTarget`, `DescribeMountTargets`, `ListTagsForResource`, `TagResource`,
plus `ec2:CreateNetworkInterface` and `ec2:DeleteNetworkInterface`.

- `elasticfilesystem:TagResource`: the file system is tagged when it is created.
- `ec2:CreateNetworkInterface` / `ec2:DeleteNetworkInterface`: EFS creates and deletes each mount target's ENI with the caller's permissions
  (see the AWS API reference for `CreateMountTarget` / `DeleteMountTarget`). `CreateMountTarget` also needs `ec2:DescribeSubnets` and `ec2:DescribeNetworkInterfaces`, which are already in the base policy.

```json
{
  "Sid": "EFS",
  "Effect": "Allow",
  "Action": [
    "elasticfilesystem:CreateFileSystem", "elasticfilesystem:DeleteFileSystem", "elasticfilesystem:DescribeFileSystems",
    "elasticfilesystem:CreateMountTarget", "elasticfilesystem:DeleteMountTarget", "elasticfilesystem:DescribeMountTargets",
    "elasticfilesystem:ListTagsForResource", "elasticfilesystem:TagResource",
    "ec2:CreateNetworkInterface", "ec2:DeleteNetworkInterface"
  ],
  "Resource": "*"
}
```

**Customer-managed KMS key for EBS volumes** (worker volumes or CSI storage classes). Replace `<key-arn>` with the ARN of the key.
`kms:CreateGrant` is restricted with `kms:GrantIsForAWSResource`, so that only AWS services such as EBS can create grants for the key, not the shoot credentials directly:

```json
[
  {
    "Sid": "KMSUseKeyForEBS",
    "Effect": "Allow",
    "Action": ["kms:Decrypt", "kms:DescribeKey", "kms:GenerateDataKeyWithoutPlaintext", "kms:ReEncrypt*"],
    "Resource": "<key-arn>"
  },
  {
    "Sid": "KMSGrantsForEBS",
    "Effect": "Allow",
    "Action": "kms:CreateGrant",
    "Resource": "<key-arn>",
    "Condition": {"Bool": {"kms:GrantIsForAWSResource": "true"}}
  }
]
```

**Spot instances:** `iam:CreateServiceLinkedRole` with the condition `iam:AWSServiceName=spot.amazonaws.com`. AWS creates the Spot service-linked role on the first Spot request in an account, if it does not exist yet.

## Restricting the policy further

- **Passing roles.** `PassRoleToEC2` allows passing any role to EC2. You can limit its `Resource` to `arn:aws:iam::*:role/shoot--*-nodes`.
  Worker pools with their own `iamInstanceProfile` then also need the role of that profile, for example by its ARN or a dedicated path like `arn:aws:iam::*:role/gardener-nodes/*`.
- **Resources.** Most EC2 statements use `Resource: "*"`. You can add an `aws:RequestedRegion` condition to limit them to the regions you use.
  Scoping `ec2:RunInstances` by resource requires allowing every resource type it touches: instance, image, subnet, security group, network interface, volume and key pair.
- **EBS volumes and snapshots.** The upstream [example policy of the EBS CSI driver](https://github.com/kubernetes-sigs/aws-ebs-csi-driver/blob/master/docs/example-iam-policy.json) restricts creating and deleting volumes and snapshots with tag conditions. You can use its statements instead of `EC2VolumesEBSCSI`.
  This only helps if `ec2:CreateTags` on volumes and snapshots is limited to tagging on creation (condition `ec2:CreateAction`), otherwise the tags can be added to any volume.
- **Instance types.** To control costs, you can add a `Deny` statement for `ec2:RunInstances` with an `ec2:InstanceType` condition. This is independent of the permissions Gardener needs.

## Security considerations

> [!IMPORTANT]
> The shoot credentials can create node roles with any inline policy (`iam:CreateRole`, `iam:PutRolePolicy`) and launch instances with them, so they can obtain any permission in the account.
> AWS prevents this with a [permissions boundary](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html), but the extension does not set one on the node role yet.
> Protect the shoot credentials accordingly, for example with a dedicated AWS account per project.

## Verifying the policy

Use credentials that have only this policy (plus the optional statements you need) in a test account. Then go through the full shoot lifecycle: create, reconcile, hibernate and wake up, rolling update of the workers, and delete.
Cover the features you use, for example an existing VPC, dual-stack, bastion, AWS Load Balancer Controller, custom route controller, EFS and encrypted volumes.
Search CloudTrail for events with `errorCode` `AccessDenied` or `Client.UnauthorizedOperation`.

EC2 returns an encoded message for denied requests. To decode it, you need `sts:DecodeAuthorizationMessage`, which Gardener itself does not need:

```bash
aws sts decode-authorization-message --encoded-message <message>
```
