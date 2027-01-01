// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package mutator

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"

	extensionswebhook "github.com/gardener/gardener/extensions/pkg/webhook"
	gardencorev1beta1helper "github.com/gardener/gardener/pkg/api/core/v1beta1/helper"
	gardencorev1beta1 "github.com/gardener/gardener/pkg/apis/core/v1beta1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	awsv1alpha1 "github.com/gardener/gardener-extension-provider-aws/pkg/apis/aws/v1alpha1"
)

// NewShootMutator returns a new instance of a shoot mutator.
func NewShootMutator(mgr manager.Manager) extensionswebhook.Mutator {
	return &shoot{
		decoder: serializer.NewCodecFactory(mgr.GetScheme(), serializer.EnableStrict).UniversalDecoder(),
	}
}

type shoot struct {
	decoder runtime.Decoder
}

const (
	overlayKey = "overlay"
	enabledKey = "enabled"
)

// Mutate mutates the given shoot object.
func (s *shoot) Mutate(_ context.Context, newObj, oldObj client.Object) error {
	shoot, ok := newObj.(*gardencorev1beta1.Shoot)
	if !ok {
		return fmt.Errorf("wrong object type %T", newObj)
	}

	// Skip if shoot is in restore or migration phase
	if wasShootRescheduledToNewSeed(shoot) {
		return nil
	}

	var oldShoot *gardencorev1beta1.Shoot
	if oldObj != nil {
		oldShoot, ok = oldObj.(*gardencorev1beta1.Shoot)
		if !ok {
			return fmt.Errorf("wrong object type %T", oldObj)
		}
	}

	if oldShoot != nil && isShootInMigrationOrRestorePhase(shoot) {
		return nil
	}

	// Skip if specs are matching
	if oldShoot != nil && reflect.DeepEqual(shoot.Spec, oldShoot.Spec) {
		return nil
	}

	// Skip if it's a workerless Shoot
	if gardencorev1beta1helper.IsWorkerless(shoot) {
		return nil
	}

	// Skip if shoot is in deletion phase
	if shoot.DeletionTimestamp != nil || oldShoot != nil && oldShoot.DeletionTimestamp != nil {
		return nil
	}

	overlayDisabled := false

	if shoot.Spec.Networking != nil {
		networkConfig, err := s.decodeNetworkConfig(shoot.Spec.Networking.ProviderConfig)
		if err != nil {
			return err
		}

		if oldShoot == nil && networkConfig[overlayKey] == nil {
			networkConfig[overlayKey] = map[string]interface{}{enabledKey: false}
		}

		if oldShoot != nil && networkConfig[overlayKey] == nil {
			oldNetworkConfig, err := s.decodeNetworkConfig(oldShoot.Spec.Networking.ProviderConfig)
			if err != nil {
				return err
			}

			if oldNetworkConfig[overlayKey] != nil {
				networkConfig[overlayKey] = oldNetworkConfig[overlayKey]
			}
		}

		if overlay, ok := networkConfig[overlayKey].(map[string]interface{}); ok {
			if !overlay[enabledKey].(bool) {
				overlayDisabled = true
			}
		}

		modifiedJSON, err := json.Marshal(networkConfig)
		if err != nil {
			return err
		}
		shoot.Spec.Networking.ProviderConfig = &runtime.RawExtension{
			Raw: modifiedJSON,
		}
	}

	controlPlaneConfig, err := s.decodeControlplaneConfig(shoot.Spec.Provider.ControlPlaneConfig)
	if err != nil {
		return err
	}

	if controlPlaneConfig.CloudControllerManager == nil {
		controlPlaneConfig.CloudControllerManager = &awsv1alpha1.CloudControllerManagerConfig{}
	}

	if overlayDisabled {
		if controlPlaneConfig.CloudControllerManager.UseCustomRouteController == nil {
			controlPlaneConfig.CloudControllerManager.UseCustomRouteController = ptr.To(true)
		} else {
			*controlPlaneConfig.CloudControllerManager.UseCustomRouteController = true
		}
	} else {
		if controlPlaneConfig.CloudControllerManager.UseCustomRouteController == nil {
			controlPlaneConfig.CloudControllerManager.UseCustomRouteController = ptr.To(false)
		} else {
			*controlPlaneConfig.CloudControllerManager.UseCustomRouteController = false
		}
	}

	// Always enable AWS load balancer controller for IPv6-only and dual-stack clusters to ensure load balancing capabilities.
	if gardencorev1beta1.IsIPv6SingleStack(shoot.Spec.Networking.IPFamilies) || len(shoot.Spec.Networking.IPFamilies) > 1 {
		if controlPlaneConfig.LoadBalancerController == nil {
			controlPlaneConfig.LoadBalancerController = &awsv1alpha1.LoadBalancerControllerConfig{}
		}
		controlPlaneConfig.LoadBalancerController.Enabled = true
	}

	shoot.Spec.Provider.ControlPlaneConfig = &runtime.RawExtension{
		Object: controlPlaneConfig,
	}

	// Disable TCP to upstream DNS queries by default on AWS. DNS over TCP may cause performance issues on larger clusters.
	if shoot.Spec.SystemComponents != nil {
		if shoot.Spec.SystemComponents.NodeLocalDNS != nil {
			if shoot.Spec.SystemComponents.NodeLocalDNS.Enabled {
				if shoot.Spec.SystemComponents.NodeLocalDNS.ForceTCPToUpstreamDNS == nil {
					shoot.Spec.SystemComponents.NodeLocalDNS.ForceTCPToUpstreamDNS = ptr.To(false)
				}
			}
		}
	}

	infraConfig, err := s.decodeInfrastructureConfig(shoot.Spec.Provider.InfrastructureConfig)
	if err != nil {
		return err
	}

	if infraConfig.EnableMTUCustomizer == nil && oldShoot == nil {
		// New cluster: default to false
		infraConfig.EnableMTUCustomizer = ptr.To(false)
		shoot.Spec.Provider.InfrastructureConfig = &runtime.RawExtension{
			Object: infraConfig,
		}
	}

	if oldShoot == nil {
		for i, worker := range shoot.Spec.Provider.Workers {
			workerConfig, err := s.decodeWorkerConfig(worker.ProviderConfig)
			if err != nil {
				return err
			}
			if workerConfig.InstanceMetadataOptions == nil {
				workerConfig.InstanceMetadataOptions = &awsv1alpha1.InstanceMetadataOptions{}
			}
			if workerConfig.InstanceMetadataOptions.HTTPPutResponseHopLimit == nil {
				workerConfig.InstanceMetadataOptions.HTTPPutResponseHopLimit = ptr.To[int32](1)
				shoot.Spec.Provider.Workers[i].ProviderConfig = &runtime.RawExtension{
					Object: workerConfig,
				}
			}
		}
	}

	return nil
}

func (s *shoot) decodeControlplaneConfig(controlPlaneConfig *runtime.RawExtension) (*awsv1alpha1.ControlPlaneConfig, error) {
	cp := &awsv1alpha1.ControlPlaneConfig{
		TypeMeta: metav1.TypeMeta{
			APIVersion: awsv1alpha1.SchemeGroupVersion.String(),
			Kind:       "ControlPlaneConfig",
		},
	}
	if controlPlaneConfig != nil && controlPlaneConfig.Raw != nil {
		if _, _, err := s.decoder.Decode(controlPlaneConfig.Raw, nil, cp); err != nil {
			return nil, err
		}
	}
	return cp, nil
}

func (s *shoot) decodeInfrastructureConfig(infraConfig *runtime.RawExtension) (*awsv1alpha1.InfrastructureConfig, error) {
	infra := &awsv1alpha1.InfrastructureConfig{
		TypeMeta: metav1.TypeMeta{
			APIVersion: awsv1alpha1.SchemeGroupVersion.String(),
			Kind:       "InfrastructureConfig",
		},
	}
	if infraConfig != nil && infraConfig.Raw != nil {
		if _, _, err := s.decoder.Decode(infraConfig.Raw, nil, infra); err != nil {
			return nil, err
		}
	}
	return infra, nil
}

func (s *shoot) decodeWorkerConfig(providerConfig *runtime.RawExtension) (*awsv1alpha1.WorkerConfig, error) {
	wc := &awsv1alpha1.WorkerConfig{
		TypeMeta: metav1.TypeMeta{
			APIVersion: awsv1alpha1.SchemeGroupVersion.String(),
			Kind:       "WorkerConfig",
		},
	}
	if providerConfig != nil && providerConfig.Raw != nil {
		if _, _, err := s.decoder.Decode(providerConfig.Raw, nil, wc); err != nil {
			return nil, err
		}
	}
	return wc, nil
}

func (s *shoot) decodeNetworkConfig(network *runtime.RawExtension) (map[string]interface{}, error) {
	var networkConfig map[string]interface{}
	if network == nil || network.Raw == nil {
		return map[string]interface{}{}, nil
	}
	if err := json.Unmarshal(network.Raw, &networkConfig); err != nil {
		return nil, err
	}
	return networkConfig, nil
}

// wasShootRescheduledToNewSeed returns true if the shoot.Spec.SeedName has been changed, but the migration operation has not started yet.
func wasShootRescheduledToNewSeed(shoot *gardencorev1beta1.Shoot) bool {
	return shoot.Status.LastOperation != nil &&
		shoot.Status.LastOperation.Type != gardencorev1beta1.LastOperationTypeMigrate &&
		shoot.Spec.SeedName != nil &&
		shoot.Status.SeedName != nil &&
		*shoot.Spec.SeedName != *shoot.Status.SeedName
}

// isShootInMigrationOrRestorePhase returns true if the shoot is currently being migrated or restored.
func isShootInMigrationOrRestorePhase(shoot *gardencorev1beta1.Shoot) bool {
	return shoot.Status.LastOperation != nil &&
		(shoot.Status.LastOperation.Type == gardencorev1beta1.LastOperationTypeRestore &&
			shoot.Status.LastOperation.State != gardencorev1beta1.LastOperationStateSucceeded ||
			shoot.Status.LastOperation.Type == gardencorev1beta1.LastOperationTypeMigrate)
}
