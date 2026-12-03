/*
 * Copyright The Kmesh Authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at:
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package workload

import (
	"net/netip"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	service_discovery_v3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/proto"
	"istio.io/istio/pilot/pkg/util/protoconv"
	"istio.io/istio/pkg/util/sets"
	"k8s.io/apimachinery/pkg/util/rand"

	"kmesh.net/kmesh/api/v2/workloadapi"
	"kmesh.net/kmesh/daemon/options"
	"kmesh.net/kmesh/pkg/bpf/restart"
	"kmesh.net/kmesh/pkg/constants"
	"kmesh.net/kmesh/pkg/controller/workload/bpfcache"
	"kmesh.net/kmesh/pkg/controller/workload/cache"
	"kmesh.net/kmesh/pkg/controller/workload/common"
	"kmesh.net/kmesh/pkg/nets"
	"kmesh.net/kmesh/pkg/utils/test"
)

func Test_handleWorkload(t *testing.T) {
	workloadMap := bpfcache.NewFakeWorkloadMap(t)
	defer bpfcache.CleanupFakeWorkloadMap(workloadMap)

	p := NewProcessor(workloadMap)

	var (
		ek bpfcache.EndpointKey
		ev bpfcache.EndpointValue
	)

	// 1. add related service
	fakeSvc := common.CreateFakeService("testsvc", "10.240.10.1", "10.240.10.2", createLoadBalancing(workloadapi.LoadBalancing_UNSPECIFIED_MODE, make([]workloadapi.LoadBalancing_Scope, 0)))
	_ = p.handleService(fakeSvc)

	// 2. add workload
	workload1 := createTestWorkloadWithService(true)
	err := p.handleWorkload(workload1)
	assert.NoError(t, err)

	workloadID := checkFrontEndMap(t, workload1.Addresses[0], p)
	checkBackendMap(t, p, workloadID, workload1)

	// 2.1 check front end map contains service
	svcID := checkFrontEndMap(t, fakeSvc.Addresses[0].Address, p)

	// 2.2 check service map contains service
	checkServiceMap(t, p, svcID, fakeSvc, 0, 1)

	// 2.3 check endpoint map now contains the workloads
	ek.BackendIndex = 1
	ek.ServiceId = svcID
	err = p.bpf.EndpointLookup(&ek, &ev)
	assert.NoError(t, err)
	assert.Equal(t, ev.BackendUid, workloadID)

	// 3. add another workload with service
	workload2 := common.CreateFakeWorkload("1.2.3.5", "", common.WithNetworkMode(workloadapi.NetworkMode_STANDARD))
	err = p.handleWorkload(workload2)
	assert.NoError(t, err)

	// 3.1 check endpoint map now contains the new workloads
	workload2ID := checkFrontEndMap(t, workload2.Addresses[0], p)
	ek.BackendIndex = 2
	ek.ServiceId = svcID
	err = p.bpf.EndpointLookup(&ek, &ev)
	assert.NoError(t, err)
	assert.Equal(t, ev.BackendUid, workload2ID)

	// 3.2 check service map contains service
	checkServiceMap(t, p, svcID, fakeSvc, 0, 2)

	// 4 modify workload2 attribute not related with services
	workload2.Waypoint = &workloadapi.GatewayAddress{
		Destination: &workloadapi.GatewayAddress_Address{
			Address: &workloadapi.NetworkAddress{
				Address: netip.MustParseAddr("10.10.10.10").AsSlice(),
			},
		},
		HboneMtlsPort: 15008,
	}

	err = p.handleWorkload(workload2)
	assert.NoError(t, err)
	checkBackendMap(t, p, workload2ID, workload2)

	// 4.1 check endpoint map now contains the new workloads
	workload2ID = checkFrontEndMap(t, workload2.Addresses[0], p)
	ek.BackendIndex = 2
	ek.ServiceId = svcID
	err = p.bpf.EndpointLookup(&ek, &ev)
	assert.NoError(t, err)
	assert.Equal(t, ev.BackendUid, workload2ID)

	// 4.2 check service map contains service
	checkServiceMap(t, p, svcID, fakeSvc, 0, 2)

	// 4.3 check backend map contains waypoint
	checkBackendMap(t, p, workload2ID, workload2)

	// 5 update workload to remove the bound services
	workload1Updated := proto.Clone(workload1).(*workloadapi.Workload)
	workload1Updated.Services = nil
	err = p.handleWorkload(workload1Updated)
	assert.NoError(t, err)

	// 5.1 check service map
	checkServiceMap(t, p, svcID, fakeSvc, 0, 1)

	// 5.2 check endpoint map
	ek.BackendIndex = 1
	ek.ServiceId = svcID
	err = p.bpf.EndpointLookup(&ek, &ev)
	assert.NoError(t, err)
	assert.Equal(t, workload2ID, ev.BackendUid)

	// 6. add namespace scoped waypoint service
	wpSvc := common.CreateFakeService("waypoint", "10.240.10.5", "10.240.10.5", createLoadBalancing(workloadapi.LoadBalancing_UNSPECIFIED_MODE, make([]workloadapi.LoadBalancing_Scope, 0)))
	_ = p.handleService(wpSvc)
	assert.Nil(t, wpSvc.Waypoint)
	// 6.1 check front end map contains service
	svcID = checkFrontEndMap(t, wpSvc.Addresses[0].Address, p)
	// 6.2 check service map contains service, but no waypoint address
	checkServiceMap(t, p, svcID, wpSvc, 0, 0)

	// 7. test add unhealthy workload
	workload3 := common.CreateFakeWorkload("1.2.3.7", "", common.WithNetworkMode(workloadapi.NetworkMode_STANDARD))
	workload3.Status = workloadapi.WorkloadStatus_UNHEALTHY
	_ = p.handleWorkload(workload3)

	addr, _ := netip.AddrFromSlice(workload3.Addresses[0])
	networkAddress := cache.NetworkAddress{
		Network: workload3.Network,
		Address: addr,
	}
	got := p.WorkloadCache.GetWorkloadByAddr(networkAddress)
	t.Logf("workload3: %v", got)
	assert.NotNil(t, got)
	assert.Equal(t, got.Status, workloadapi.WorkloadStatus_UNHEALTHY)
	checkNotExistInFrontEndMap(t, workload3.Addresses[0], p)

	// 8. update workload from healthy to unhealthy, should remove it from bpf endpoint map
	workload2.Status = workloadapi.WorkloadStatus_UNHEALTHY
	_ = p.handleWorkload(workload2)
	checkNotExistInEndpointMap(t, p, fakeSvc, []uint32{workload2ID})
	checkFrontEndMap(t, workload2.Addresses[0], p)
	checkBackendMap(t, p, workload2ID, workload2)

	// 9. delete service
	p.handleRemovedAddresses([]string{fakeSvc.ResourceName()})
	checkNotExistInFrontEndMap(t, fakeSvc.Addresses[0].Address, p)

	hashNameClean(p)
}

func Test_handleWaypointWithHostname(t *testing.T) {
	// Mainly used to test whether processor can correctly handle
	// different types of waypoint address without panic.
	workloadMap := bpfcache.NewFakeWorkloadMap(t)
	p := NewProcessor(workloadMap)

	// Waypoint with network address.
	svc1 := common.CreateFakeService("svc1", "10.240.10.1", "10.240.10.200", createLoadBalancing(workloadapi.LoadBalancing_UNSPECIFIED_MODE, make([]workloadapi.LoadBalancing_Scope, 0)))
	wl1 := common.CreateFakeWorkload("1.2.3.5", "10.240.10.200", common.WithNetworkMode(workloadapi.NetworkMode_STANDARD))
	// Waypoint with hostname.
	svc2 := common.CreateFakeService("svc2", "10.240.10.2", "default/waypoint.default.svc.cluster.local", createLoadBalancing(workloadapi.LoadBalancing_UNSPECIFIED_MODE, make([]workloadapi.LoadBalancing_Scope, 0)))
	wl2 := common.CreateFakeWorkload("1.2.3.6", "default/waypoint.default.svc.cluster.local", common.WithNetworkMode(workloadapi.NetworkMode_STANDARD))

	p.handleServicesAndWorkloads([]*workloadapi.Service{svc1, svc2}, []*workloadapi.Workload{wl1, wl2})

	// Front end map includes svc1 but not svc2 as its waypoint is not resolved.
	svc1ID := checkFrontEndMap(t, svc1.Addresses[0].Address, p)
	checkServiceMap(t, p, svc1ID, svc1, 0, 0)

	checkNotExistInFrontEndMap(t, svc2.Addresses[0].Address, p)

	// Back end map includes wl1 but not wl2 as its waypoint is not resolved.
	wl1ID := checkFrontEndMap(t, wl1.Addresses[0], p)
	checkBackendMap(t, p, wl1ID, wl1)

	checkNotExistInFrontEndMap(t, wl2.Addresses[0], p)

	waypointIP := "10.240.10.3"
	waypointsvc := common.CreateFakeService("waypoint", waypointIP, "", createLoadBalancing(workloadapi.LoadBalancing_UNSPECIFIED_MODE, make([]workloadapi.LoadBalancing_Scope, 0)))
	p.handleServicesAndWorkloads([]*workloadapi.Service{waypointsvc}, []*workloadapi.Workload{})

	// Front end map includes svc2 and waypointsvc now.
	svc2ID := checkFrontEndMap(t, svc2.Addresses[0].Address, p)
	checkServiceMap(t, p, svc2ID, svc2, 0, 0)
	wID := checkFrontEndMap(t, waypointsvc.Addresses[0].Address, p)
	checkServiceMap(t, p, wID, waypointsvc, 0, 0)

	// Front end map includes wl2 now.
	wl2ID := checkFrontEndMap(t, wl2.Addresses[0], p)
	checkBackendMap(t, p, wl2ID, wl2)

	// Insert svc and workload whose waypoint hostname can be resolved directly.
	svc3 := common.CreateFakeService("svc3", "10.240.10.4", "default/waypoint.default.svc.cluster.local", createLoadBalancing(workloadapi.LoadBalancing_UNSPECIFIED_MODE, make([]workloadapi.LoadBalancing_Scope, 0)))
	wl3 := common.CreateFakeWorkload("1.2.3.6", "default/waypoint.default.svc.cluster.local", common.WithNetworkMode(workloadapi.NetworkMode_STANDARD))
	p.handleServicesAndWorkloads([]*workloadapi.Service{svc3}, []*workloadapi.Workload{wl3})

	svc3ID := checkFrontEndMap(t, svc3.Addresses[0].Address, p)
	checkServiceMap(t, p, svc3ID, svc3, 0, 0)
	wl3ID := checkFrontEndMap(t, wl3.Addresses[0], p)
	checkBackendMap(t, p, wl3ID, wl3)
}

func Test_hostnameNetworkMode(t *testing.T) {
	workloadMap := bpfcache.NewFakeWorkloadMap(t)
	p := NewProcessor(workloadMap)
	workload := common.CreateFakeWorkload("1.2.3.4", "", common.WithNetworkMode(workloadapi.NetworkMode_STANDARD))
	workloadWithoutService := common.CreateFakeWorkload("1.2.3.5", "", common.WithNetworkMode(workloadapi.NetworkMode_STANDARD))
	workloadWithoutService.Services = nil
	workloadHostname := common.CreateFakeWorkload("1.2.3.6", "", common.WithNetworkMode(workloadapi.NetworkMode_STANDARD))

	p.handleWorkload(workload)
	p.handleWorkload(workloadWithoutService)
	p.handleWorkload(workloadHostname)

	// Check Workload Cache
	checkWorkloadCache(t, p, workload)
	checkWorkloadCache(t, p, workloadWithoutService)
	checkWorkloadCache(t, p, workloadHostname)

	// Check Frontend Map
	checkFrontEndMapWithNetworkMode(t, workload.Addresses[0], p, workload.NetworkMode)
	checkFrontEndMapWithNetworkMode(t, workloadWithoutService.Addresses[0], p, workloadWithoutService.NetworkMode)
	checkFrontEndMapWithNetworkMode(t, workloadHostname.Addresses[0], p, workloadHostname.NetworkMode)
}

func checkWorkloadCache(t *testing.T, p *Processor, workload *workloadapi.Workload) {
	ip := workload.Addresses[0]
	address := cache.NetworkAddress{
		Network: workload.Network,
	}
	address.Address, _ = netip.AddrFromSlice(ip)
	// host network mode is not managed by kmesh
	if workload.NetworkMode == workloadapi.NetworkMode_HOST_NETWORK {
		assert.Nil(t, p.WorkloadCache.GetWorkloadByAddr(address))
	} else {
		assert.NotNil(t, p.WorkloadCache.GetWorkloadByAddr(address))
	}
	// We store pods by their uids regardless of their network mode
	assert.NotNil(t, p.WorkloadCache.GetWorkloadByUid(workload.Uid))
}

func checkServiceMap(t *testing.T, p *Processor, svcId uint32, fakeSvc *workloadapi.Service, priority uint32, endpointCount uint32) {
	var sv bpfcache.ServiceValue
	err := p.bpf.ServiceLookup(&bpfcache.ServiceKey{ServiceId: svcId}, &sv)
	assert.NoError(t, err)
	assert.Equal(t, endpointCount, sv.EndpointCount[priority])
	waypointAddr := fakeSvc.GetWaypoint().GetAddress().GetAddress()
	if waypointAddr != nil {
		assert.Equal(t, true, test.EqualIp(sv.WaypointAddr, waypointAddr))
	}

	assert.Equal(t, sv.WaypointPort, nets.ConvertPortToBigEndian(fakeSvc.Waypoint.GetHboneMtlsPort()))
}

func checkNotExistInEndpointMap(t *testing.T, p *Processor, fakeSvc *workloadapi.Service, backendUid []uint32) {
	endpoints := p.bpf.GetAllEndpointsForService(p.hashName.Hash(fakeSvc.ResourceName()))
	t.Logf("endpoints number: %v", len(endpoints))

	all := sets.New[uint32](backendUid...)
	for _, endpoint := range endpoints {
		if all.Contains(endpoint.BackendUid) {
			t.Fatalf("endpoint %v still exists", endpoint.BackendUid)
		}
	}
}

func checkEndpointMap(t *testing.T, p *Processor, fakeSvc *workloadapi.Service, backendUid []uint32) {
	endpoints := p.bpf.GetAllEndpointsForService(p.hashName.Hash(fakeSvc.ResourceName()))
	assert.Equal(t, len(endpoints), len(backendUid))

	all := sets.New[uint32](backendUid...)
	for _, endpoint := range endpoints {
		if !all.Contains(endpoint.BackendUid) {
			t.Fatalf("endpoint %v, unexpected", endpoint.BackendUid)
		}
	}
}

func checkBackendMap(t *testing.T, p *Processor, workloadID uint32, wl *workloadapi.Workload) {
	var bv bpfcache.BackendValue
	err := p.bpf.BackendLookup(&bpfcache.BackendKey{BackendUid: workloadID}, &bv)
	assert.NoError(t, err)
	assert.Equal(t, true, test.EqualIp(bv.Ip, wl.Addresses[0]))
	waypointAddr := wl.GetWaypoint().GetAddress().GetAddress()
	if waypointAddr != nil {
		assert.Equal(t, true, test.EqualIp(bv.WaypointAddr, waypointAddr))
	}
	assert.Equal(t, bv.WaypointPort, nets.ConvertPortToBigEndian(wl.GetWaypoint().GetHboneMtlsPort()))
}

func checkFrontEndMapWithNetworkMode(t *testing.T, ip []byte, p *Processor, networkMode workloadapi.NetworkMode) (upstreamId uint32) {
	var fk bpfcache.FrontendKey
	var fv bpfcache.FrontendValue
	nets.CopyIpByteFromSlice(&fk.Ip, ip)
	err := p.bpf.FrontendLookup(&fk, &fv)
	if networkMode != workloadapi.NetworkMode_HOST_NETWORK {
		assert.NoError(t, err)
		upstreamId = fv.UpstreamId
	} else {
		assert.Error(t, err)
	}
	return
}

func checkFrontEndMap(t *testing.T, ip []byte, p *Processor) (upstreamId uint32) {
	var fk bpfcache.FrontendKey
	var fv bpfcache.FrontendValue
	nets.CopyIpByteFromSlice(&fk.Ip, ip)
	err := p.bpf.FrontendLookup(&fk, &fv)
	assert.NoError(t, err)
	upstreamId = fv.UpstreamId
	return
}

func checkNotExistInFrontEndMap(t *testing.T, ip []byte, p *Processor) {
	var fk bpfcache.FrontendKey
	var fv bpfcache.FrontendValue
	nets.CopyIpByteFromSlice(&fk.Ip, ip)
	err := p.bpf.FrontendLookup(&fk, &fv)
	if err == nil {
		t.Fatalf("expected not exist error")
	}
}

func BenchmarkAddNewServicesWithWorkload(b *testing.B) {
	t := &testing.T{}
	config := options.BpfConfig{
		Mode:        constants.DualEngineMode,
		BpfFsPath:   "/sys/fs/bpf",
		Cgroup2Path: "/mnt/kmesh_cgroup2",
		EnableMda:   false,
	}
	cleanup, bpfLoader := test.InitBpfMap(t, config)
	b.Cleanup(cleanup)

	workloadController, err := NewController(bpfLoader.GetBpfWorkload(), false, false)
	assert.NoError(t, err)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		workload := createTestWorkloadWithService(true)
		err := workloadController.Processor.handleWorkload(workload)
		assert.NoError(t, err)
	}
	workloadController.Processor.hashName.Reset()
}

func createTestWorkloadWithService(withService bool) *workloadapi.Workload {
	workload := workloadapi.Workload{
		Namespace:         "ns",
		Name:              "name",
		Addresses:         [][]byte{netip.AddrFrom4([4]byte{1, 2, 3, 4}).AsSlice()},
		Network:           "testnetwork",
		CanonicalName:     "foo",
		CanonicalRevision: "latest",
		WorkloadType:      workloadapi.WorkloadType_POD,
		WorkloadName:      "name",
		Status:            workloadapi.WorkloadStatus_HEALTHY,
		ClusterId:         "cluster0",
		Services:          map[string]*workloadapi.PortList{},
	}

	if withService == true {
		workload.Services = map[string]*workloadapi.PortList{
			"default/testsvc.default.svc.cluster.local": {
				Ports: []*workloadapi.Port{
					{
						ServicePort: 80,
						TargetPort:  8080,
					},
					{
						ServicePort: 81,
						TargetPort:  8180,
					},
					{
						ServicePort: 82,
						TargetPort:  82,
					},
				},
			},
		}
	}
	workload.Uid = "cluster0/" + rand.String(6)
	return &workload
}

func createLoadBalancing(mode workloadapi.LoadBalancing_Mode, scopes []workloadapi.LoadBalancing_Scope) *workloadapi.LoadBalancing {
	return &workloadapi.LoadBalancing{
		RoutingPreference: scopes,
		Mode:              mode,
	}
}

func createLocality(region, zone, subzone string) *workloadapi.Locality {
	return &workloadapi.Locality{
		Region:  region,
		Zone:    zone,
		Subzone: subzone,
	}
}

func createWorkload(name, ip, nodeName string, networkload workloadapi.NetworkMode, locality *workloadapi.Locality, services ...string) *workloadapi.Workload {
	workload := workloadapi.Workload{
		Uid:               "cluster0//Pod/default/" + name,
		Node:              nodeName,
		Namespace:         "default",
		Name:              name,
		Addresses:         [][]byte{netip.MustParseAddr(ip).AsSlice()},
		Network:           "testnetwork",
		CanonicalName:     "foo",
		CanonicalRevision: "latest",
		WorkloadType:      workloadapi.WorkloadType_POD,
		WorkloadName:      "name",
		Status:            workloadapi.WorkloadStatus_HEALTHY,
		ClusterId:         "cluster0",
		NetworkMode:       networkload,
		Locality:          locality,
	}
	workload.Services = make(map[string]*workloadapi.PortList, len(services))
	for _, svc := range services {
		workload.Services["default/"+svc+".default.svc.cluster.local"] = &workloadapi.PortList{
			Ports: []*workloadapi.Port{
				{
					ServicePort: 80,
					TargetPort:  8080,
				},
				{
					ServicePort: 81,
					TargetPort:  8180,
				},
				{
					ServicePort: 82,
					TargetPort:  82,
				},
			},
		}
	}
	return &workload
}

func TestRestart(t *testing.T) {
	workloadMap := bpfcache.NewFakeWorkloadMap(t)
	defer bpfcache.CleanupFakeWorkloadMap(workloadMap)

	p := NewProcessor(workloadMap)

	res := &service_discovery_v3.DeltaDiscoveryResponse{}

	// 1. First simulate normal start
	// 1.1 add related service
	svc1 := common.CreateFakeService("svc1", "10.240.10.1", "10.240.10.200", createLoadBalancing(workloadapi.LoadBalancing_UNSPECIFIED_MODE, make([]workloadapi.LoadBalancing_Scope, 0)))
	svc2 := common.CreateFakeService("svc2", "10.240.10.2", "10.240.10.200", createLoadBalancing(workloadapi.LoadBalancing_UNSPECIFIED_MODE, make([]workloadapi.LoadBalancing_Scope, 0)))
	svc3 := common.CreateFakeService("svc3", "10.240.10.3", "10.240.10.200", createLoadBalancing(workloadapi.LoadBalancing_UNSPECIFIED_MODE, make([]workloadapi.LoadBalancing_Scope, 0)))
	for _, svc := range []*workloadapi.Service{svc1, svc2, svc3} {
		addr := serviceToAddress(svc)
		res.Resources = append(res.Resources, &service_discovery_v3.Resource{
			Resource: protoconv.MessageToAny(addr),
		})
	}

	// 1.2 add workload
	wl1 := createWorkload("wl1", "10.244.0.1", os.Getenv("NODE_NAME"), workloadapi.NetworkMode_STANDARD, createLocality("r1", "z1", "s1"), "svc1", "svc2")
	wl2 := createWorkload("wl2", "10.244.0.2", os.Getenv("NODE_NAME"), workloadapi.NetworkMode_STANDARD, createLocality("r1", "z1", "s1"), "svc2", "svc3")
	wl3 := createWorkload("wl3", "10.244.0.3", os.Getenv("NODE_NAME"), workloadapi.NetworkMode_STANDARD, createLocality("r1", "z1", "s1"), "svc3")
	for _, wl := range []*workloadapi.Workload{wl1, wl2, wl3} {
		addr := workloadToAddress(wl)
		res.Resources = append(res.Resources, &service_discovery_v3.Resource{
			Resource: protoconv.MessageToAny(addr),
		})
	}

	err := p.handleAddressTypeResponse(res)
	assert.NoError(t, err)

	// check front end map
	for _, wl := range []*workloadapi.Workload{wl1, wl2, wl3} {
		checkFrontEndMap(t, wl.Addresses[0], p)
	}
	for _, svc := range []*workloadapi.Service{svc1, svc2, svc3} {
		checkFrontEndMap(t, svc.Addresses[0].Address, p)
	}
	assert.Equal(t, 6, p.bpf.FrontendCount())
	// check service map
	t.Log("1. check service map")
	checkServiceMap(t, p, p.hashName.Hash(svc1.ResourceName()), svc1, 0, 1)
	checkServiceMap(t, p, p.hashName.Hash(svc2.ResourceName()), svc2, 0, 2)
	checkServiceMap(t, p, p.hashName.Hash(svc3.ResourceName()), svc3, 0, 2)
	assert.Equal(t, 3, p.bpf.ServiceCount())
	// check endpoint map
	t.Log("1. check endpoint map")
	checkEndpointMap(t, p, svc1, []uint32{p.hashName.Hash(wl1.ResourceName())})
	checkEndpointMap(t, p, svc2, []uint32{p.hashName.Hash(wl1.ResourceName()), p.hashName.Hash(wl2.ResourceName())})
	checkEndpointMap(t, p, svc3, []uint32{p.hashName.Hash(wl2.ResourceName()), p.hashName.Hash(wl3.ResourceName())})
	assert.Equal(t, 5, p.bpf.EndpointCount())
	// check backend map
	for _, wl := range []*workloadapi.Workload{wl1, wl2, wl3} {
		checkBackendMap(t, p, p.hashName.Hash(wl.ResourceName()), wl)
	}
	assert.Equal(t, 3, p.bpf.BackendCount())

	// 2. Second simulate restart
	// Set a restart label and simulate missing data in the cache
	restart.SetStartType(restart.Restart)
	// reconstruct a new processor
	p = NewProcessor(workloadMap)
	p.bpf.RestoreEndpointKeys()
	// 2.1 simulate workload add/delete during restart
	// simulate workload update during restart

	// wl1 now only belong to svc1
	delete(wl1.Services, "default/svc2.default.svc.cluster.local")
	// wl2 now belong to svc1, svc2, svc3
	wl2.Services["default/svc1.default.svc.cluster.local"] = &workloadapi.PortList{
		Ports: []*workloadapi.Port{
			{
				ServicePort: 80,
				TargetPort:  8080,
			},
			{
				ServicePort: 81,
				TargetPort:  8180,
			},
			{
				ServicePort: 82,
				TargetPort:  82,
			},
		},
	}

	wl4 := createWorkload("wl4", "10.244.0.4", os.Getenv("NODE_NAME"), workloadapi.NetworkMode_STANDARD, createLocality("r1", "z1", "s1"), "svc4")
	svc4 := common.CreateFakeService("svc4", "10.240.10.4", "10.240.10.200", createLoadBalancing(workloadapi.LoadBalancing_UNSPECIFIED_MODE, make([]workloadapi.LoadBalancing_Scope, 0)))

	res = &service_discovery_v3.DeltaDiscoveryResponse{}
	// wl3 deleted during restart
	for _, wl := range []*workloadapi.Workload{wl1, wl2, wl4} {
		addr := workloadToAddress(wl)
		res.Resources = append(res.Resources, &service_discovery_v3.Resource{
			Resource: protoconv.MessageToAny(addr),
		})
	}

	for _, svc := range []*workloadapi.Service{svc1, svc2, svc3, svc4} {
		addr := serviceToAddress(svc)
		res.Resources = append(res.Resources, &service_discovery_v3.Resource{
			Resource: protoconv.MessageToAny(addr),
		})
	}

	err = p.handleAddressTypeResponse(res)
	assert.NoError(t, err)

	// check front end map
	t.Log("2. check front end map")
	for _, wl := range []*workloadapi.Workload{wl1, wl2, wl4} {
		checkFrontEndMap(t, wl.Addresses[0], p)
	}
	for _, svc := range []*workloadapi.Service{svc1, svc2, svc3, svc4} {
		checkFrontEndMap(t, svc.Addresses[0].Address, p)
	}
	assert.Equal(t, 7, p.bpf.FrontendCount())

	// check service map
	checkServiceMap(t, p, p.hashName.Hash(svc1.ResourceName()), svc1, 0, 2) // svc1 has 2 wl1, wl2
	checkServiceMap(t, p, p.hashName.Hash(svc2.ResourceName()), svc2, 0, 1) // svc2 has 1  wl2
	checkServiceMap(t, p, p.hashName.Hash(svc3.ResourceName()), svc3, 0, 1) // svc3 has 1  wl2
	checkServiceMap(t, p, p.hashName.Hash(svc4.ResourceName()), svc4, 0, 1) // svc4 has 1  wl4
	assert.Equal(t, 4, p.bpf.ServiceCount())
	// check endpoint map
	checkEndpointMap(t, p, svc1, []uint32{p.hashName.Hash(wl1.ResourceName()), p.hashName.Hash(wl2.ResourceName())})
	checkEndpointMap(t, p, svc2, []uint32{p.hashName.Hash(wl2.ResourceName())})
	checkEndpointMap(t, p, svc3, []uint32{p.hashName.Hash(wl2.ResourceName())})
	checkEndpointMap(t, p, svc4, []uint32{p.hashName.Hash(wl4.ResourceName())})
	assert.Equal(t, 5, p.bpf.EndpointCount())
	// check backend map
	for _, wl := range []*workloadapi.Workload{wl1, wl2, wl4} {
		checkBackendMap(t, p, p.hashName.Hash(wl.ResourceName()), wl)
	}
	assert.Equal(t, 3, p.bpf.BackendCount())

	hashNameClean(p)
}

// The hashname will be saved as a file by default.
// If it is not cleaned, it will affect other use cases.
func hashNameClean(p *Processor) {
	for str := range p.hashName.GetStrToNum() {
		dummyWorkload := &workloadapi.Workload{Uid: str}
		if err := p.removeWorkloadFromBpfMap(dummyWorkload); err != nil {
			log.Errorf("RemoveWorkloadResource failed: %v", err)
		}

		if err := p.removeServiceResourceFromBpfMap(nil, str); err != nil {
			log.Errorf("RemoveServiceResource failed: %v", err)
		}
		p.hashName.Delete(str)
	}
	p.hashName.Reset()
}

func workloadToAddress(wl *workloadapi.Workload) *workloadapi.Address {
	return &workloadapi.Address{
		Type: &workloadapi.Address_Workload{
			Workload: wl,
		},
	}
}

func serviceToAddress(service *workloadapi.Service) *workloadapi.Address {
	return &workloadapi.Address{
		Type: &workloadapi.Address_Service{
			Service: service,
		},
	}
}

func TestLBPolicyUpdate(t *testing.T) {
	workloadMap := bpfcache.NewFakeWorkloadMap(t)
	defer bpfcache.CleanupFakeWorkloadMap(workloadMap)

	p := NewProcessor(workloadMap)

	res1 := &service_discovery_v3.DeltaDiscoveryResponse{}
	res2 := &service_discovery_v3.DeltaDiscoveryResponse{}
	res3 := &service_discovery_v3.DeltaDiscoveryResponse{}

	// 1. First normal start
	// 1.1 add related service
	localityLBScope := make([]workloadapi.LoadBalancing_Scope, 0)
	localityLBScope = append(localityLBScope, workloadapi.LoadBalancing_REGION)
	localityLBScope = append(localityLBScope, workloadapi.LoadBalancing_ZONE)
	localityLBScope = append(localityLBScope, workloadapi.LoadBalancing_SUBZONE)
	randomLoadBlanacing := createLoadBalancing(workloadapi.LoadBalancing_UNSPECIFIED_MODE, make([]workloadapi.LoadBalancing_Scope, 0))
	localityLoadBlanacing := createLoadBalancing(workloadapi.LoadBalancing_FAILOVER, localityLBScope)
	randomSvc := common.CreateFakeService("svc1", "10.240.10.1", "10.240.10.200", randomLoadBlanacing)
	llbSvc := common.CreateFakeService("svc1", "10.240.10.1", "10.240.10.200", localityLoadBlanacing)

	addr := serviceToAddress(randomSvc)
	res1.Resources = append(res1.Resources, &service_discovery_v3.Resource{
		Resource: protoconv.MessageToAny(addr),
	})

	// 1.2 add workload
	// The nodeName of kmesh processor are set with os.Getenv("NODE_NAME"), same nodeName means workload and kmesh are belongs to one node, they have same Locality.
	wl1 := createWorkload("wl1", "10.244.0.1", os.Getenv("NODE_NAME"), workloadapi.NetworkMode_STANDARD, createLocality("r1", "z1", "s1"), "svc1") // prio 0
	wl2 := createWorkload("wl2", "10.244.0.2", "other", workloadapi.NetworkMode_STANDARD, createLocality("r1", "z1", "s2"), "svc1")                // prio 1
	wl3 := createWorkload("wl3", "10.244.0.3", "other", workloadapi.NetworkMode_STANDARD, createLocality("r1", "z2", "s2"), "svc1")                // prio 2
	wl4 := createWorkload("wl4", "10.244.0.4", "other", workloadapi.NetworkMode_STANDARD, createLocality("r2", "z2", "s2"), "svc1")                // prio 3
	backendUid := []uint32{p.hashName.Hash(wl1.GetUid()), p.hashName.Hash((wl2.GetUid())), p.hashName.Hash((wl3.GetUid())), p.hashName.Hash((wl4.GetUid()))}

	for _, wl := range []*workloadapi.Workload{wl1, wl2, wl3, wl4} {
		addr := workloadToAddress(wl)
		res1.Resources = append(res1.Resources, &service_discovery_v3.Resource{
			Resource: protoconv.MessageToAny(addr),
		})
	}

	err := p.handleAddressTypeResponse(res1)
	assert.NoError(t, err)

	// check front end map
	for _, wl := range []*workloadapi.Workload{wl1, wl2, wl3, wl4} {
		checkFrontEndMap(t, wl.Addresses[0], p)
	}

	checkFrontEndMap(t, randomSvc.Addresses[0].Address, p)
	assert.Equal(t, 5, p.bpf.FrontendCount())

	// check service map
	t.Log("1. check service map")
	checkServiceMap(t, p, p.hashName.Hash(randomSvc.ResourceName()), randomSvc, 0, 4)
	checkServiceMap(t, p, p.hashName.Hash(randomSvc.ResourceName()), randomSvc, 1, 0)
	checkServiceMap(t, p, p.hashName.Hash(randomSvc.ResourceName()), randomSvc, 2, 0)
	checkServiceMap(t, p, p.hashName.Hash(randomSvc.ResourceName()), randomSvc, 3, 0)
	assert.Equal(t, 1, p.bpf.ServiceCount())
	// check endpoint map
	t.Log("2. check endpoint map")

	checkEndpointMap(t, p, randomSvc, backendUid)
	assert.Equal(t, 4, p.bpf.EndpointCount())
	// check backend map
	t.Log("3. check backend map")
	for _, wl := range []*workloadapi.Workload{wl1, wl2, wl3, wl4} {
		checkBackendMap(t, p, p.hashName.Hash(wl.ResourceName()), wl)
	}
	assert.Equal(t, 4, p.bpf.BackendCount())

	// 2. Locality Loadbalance Update from random to locality LB
	t.Log("lb policy update to locality lb")
	addr = serviceToAddress(llbSvc)
	res2.Resources = append(res2.Resources, &service_discovery_v3.Resource{
		Resource: protoconv.MessageToAny(addr),
	})

	err = p.handleAddressTypeResponse(res2)
	assert.NoError(t, err)

	assert.Equal(t, 5, p.bpf.FrontendCount())
	// check service map
	t.Log("4. check service map")
	checkServiceMap(t, p, p.hashName.Hash(llbSvc.ResourceName()), llbSvc, 0, 1)
	checkServiceMap(t, p, p.hashName.Hash(llbSvc.ResourceName()), llbSvc, 1, 1)
	checkServiceMap(t, p, p.hashName.Hash(llbSvc.ResourceName()), llbSvc, 2, 1)
	checkServiceMap(t, p, p.hashName.Hash(llbSvc.ResourceName()), llbSvc, 3, 1)
	assert.Equal(t, 1, p.bpf.ServiceCount())
	// check endpoint map
	t.Log("5. check endpoint map")
	checkEndpointMap(t, p, llbSvc, backendUid)
	assert.Equal(t, 4, p.bpf.EndpointCount())

	// 3. Locality Loadbalance Update from locality LB to random
	addr = serviceToAddress(randomSvc)
	res3.Resources = append(res3.Resources, &service_discovery_v3.Resource{
		Resource: protoconv.MessageToAny(addr),
	})

	err = p.handleAddressTypeResponse(res3)
	assert.NoError(t, err)

	assert.Equal(t, 5, p.bpf.FrontendCount())
	// check service map
	t.Log("6. check service map")
	checkServiceMap(t, p, p.hashName.Hash(randomSvc.ResourceName()), randomSvc, 0, 4) // 4 1
	checkServiceMap(t, p, p.hashName.Hash(randomSvc.ResourceName()), randomSvc, 1, 0) // 0 1
	checkServiceMap(t, p, p.hashName.Hash(randomSvc.ResourceName()), randomSvc, 2, 0) // 0 1
	checkServiceMap(t, p, p.hashName.Hash(randomSvc.ResourceName()), randomSvc, 3, 0) // 0 1
	assert.Equal(t, 1, p.bpf.ServiceCount())
	// check endpoint map
	t.Log("7. check endpoint map")
	checkEndpointMap(t, p, randomSvc, backendUid)
	assert.Equal(t, 4, p.bpf.EndpointCount())

	hashNameClean(p)
}

// A service update that changes the load balancing mode can also change the target port, the waypoint and the VIP
// in the same update. All of them must reach the bpf maps, together with the endpoint counts of the new mode.
func TestLBPolicyUpdateWithServiceChanges(t *testing.T) {
	workloadMap := bpfcache.NewFakeWorkloadMap(t)
	defer bpfcache.CleanupFakeWorkloadMap(workloadMap)

	p := NewProcessor(workloadMap)
	defer hashNameClean(p)

	localityLBScope := []workloadapi.LoadBalancing_Scope{workloadapi.LoadBalancing_REGION, workloadapi.LoadBalancing_ZONE, workloadapi.LoadBalancing_SUBZONE}
	randomLB := createLoadBalancing(workloadapi.LoadBalancing_UNSPECIFIED_MODE, nil)
	localityLB := createLoadBalancing(workloadapi.LoadBalancing_FAILOVER, localityLBScope)

	newSvc := func(vip, waypoint string, waypointPort, targetPort uint32, lb *workloadapi.LoadBalancing) *workloadapi.Service {
		svc := common.CreateFakeService("svc1", vip, waypoint, lb)
		svc.Waypoint.HboneMtlsPort = waypointPort
		svc.Ports[0].TargetPort = targetPort
		return svc
	}
	handle := func(addrs ...*workloadapi.Address) {
		res := &service_discovery_v3.DeltaDiscoveryResponse{}
		for _, addr := range addrs {
			res.Resources = append(res.Resources, &service_discovery_v3.Resource{Resource: protoconv.MessageToAny(addr)})
		}
		assert.NoError(t, p.handleAddressTypeResponse(res))
	}
	counts := func(prio0, prio1 uint32) (c [bpfcache.PrioCount]uint32) {
		c[0], c[1] = prio0, prio1
		return
	}

	randomSvc := newSvc("10.240.10.1", "10.240.10.200", 15008, 8080, randomLB)
	svcId := p.hashName.Hash(randomSvc.ResourceName())
	checkService := func(svc *workloadapi.Service, endpointCount [bpfcache.PrioCount]uint32) {
		var sv bpfcache.ServiceValue
		assert.NoError(t, p.bpf.ServiceLookup(&bpfcache.ServiceKey{ServiceId: svcId}, &sv))
		assert.Equal(t, uint32(svc.GetLoadBalancing().GetMode()), sv.LbPolicy)
		assert.Equal(t, endpointCount, sv.EndpointCount)
		for i, port := range svc.GetPorts() {
			assert.Equal(t, nets.ConvertPortToBigEndian(port.GetServicePort()), sv.ServicePort[i])
			assert.Equal(t, nets.ConvertPortToBigEndian(port.GetTargetPort()), sv.TargetPort[i])
		}
		assert.True(t, test.EqualIp(sv.WaypointAddr, svc.GetWaypoint().GetAddress().GetAddress()))
		assert.Equal(t, nets.ConvertPortToBigEndian(svc.GetWaypoint().GetHboneMtlsPort()), sv.WaypointPort)
	}
	checkVIP := func(vip string, owned bool) {
		var fk bpfcache.FrontendKey
		var fv bpfcache.FrontendValue
		nets.CopyIpByteFromSlice(&fk.Ip, netip.MustParseAddr(vip).AsSlice())
		err := p.bpf.FrontendLookup(&fk, &fv)
		if !owned {
			assert.ErrorIs(t, err, ebpf.ErrKeyNotExist, "%s must be removed from the frontend map", vip)
			return
		}
		if assert.NoError(t, err, "%s must be in the frontend map", vip) {
			assert.Equal(t, svcId, fv.UpstreamId)
		}
	}

	// wl1 is on this node and gets priority 0 with locality load balancing, wl2 only matches region and zone.
	wl1 := createWorkload("wl1", "10.244.0.1", os.Getenv("NODE_NAME"), workloadapi.NetworkMode_STANDARD, createLocality("r1", "z1", "s1"), "svc1")
	wl2 := createWorkload("wl2", "10.244.0.2", "other", workloadapi.NetworkMode_STANDARD, createLocality("r1", "z1", "s2"), "svc1")
	handle(serviceToAddress(randomSvc), workloadToAddress(wl1), workloadToAddress(wl2))
	checkService(randomSvc, counts(2, 0))
	checkVIP("10.240.10.1", true)

	t.Log("random to locality load balancing, with a new target port, waypoint address and port, and VIP")
	localitySvc := newSvc("10.240.10.2", "10.240.10.201", 15018, 9090, localityLB)
	handle(serviceToAddress(localitySvc))
	checkService(localitySvc, counts(1, 1))
	checkVIP("10.240.10.1", false)
	checkVIP("10.240.10.2", true)

	t.Log("locality to random load balancing, with a new target port, waypoint address and port, and VIP")
	randomSvc = newSvc("10.240.10.3", "10.240.10.202", 15028, 9191, randomLB)
	handle(serviceToAddress(randomSvc))
	checkService(randomSvc, counts(2, 0))
	checkVIP("10.240.10.2", false)
	checkVIP("10.240.10.3", true)
}

func TestGetServiceByAddress(t *testing.T) {
	t.Run("test get service in serviceCache", func(t *testing.T) {
		workloadMap := bpfcache.NewFakeWorkloadMap(t)
		defer bpfcache.CleanupFakeWorkloadMap(workloadMap)

		p := NewProcessor(workloadMap)
		svc := common.CreateFakeService("svc4", "10.240.10.4", "10.240.10.200", createLoadBalancing(workloadapi.LoadBalancing_UNSPECIFIED_MODE, make([]workloadapi.LoadBalancing_Scope, 0)))
		p.ServiceCache.AddOrUpdateService(svc)
		got := p.getServiceByAddress([]byte{10, 240, 10, 4})
		assert.Equal(t, svc, got)
	})
}

func TestUpdateWorkloadInFrontendMap(t *testing.T) {
	t.Run("test workload and service conflict", func(t *testing.T) {
		workloadMap := bpfcache.NewFakeWorkloadMap(t)
		defer bpfcache.CleanupFakeWorkloadMap(workloadMap)

		p := NewProcessor(workloadMap)
		svc := common.CreateFakeService("svc1", "10.240.10.1", "10.240.10.200", createLoadBalancing(workloadapi.LoadBalancing_UNSPECIFIED_MODE, make([]workloadapi.LoadBalancing_Scope, 0)))
		wl := createWorkload("wl1", "10.244.10.1", os.Getenv("NODE_NAME"), workloadapi.NetworkMode_STANDARD, createLocality("r1", "z1", "s1"), "svc1", "svc2")
		p.ServiceCache.AddOrUpdateService(svc)
		err := p.updateWorkloadInFrontendMap(wl)
		assert.NoError(t, err)
	})
}

// TestLocalityLBWithNilLocalityInfo verifies that workloads are correctly added
// to service endpoints even when LocalityInfo is nil in locality LB mode.
// This tests the fix for the issue where waypoint addresses were missing in
// ebpf/endpoints because LocalityInfo was not initialized when workloads from
// other nodes arrived before any local workload.
func TestLocalityLBWithNilLocalityInfo(t *testing.T) {
	workloadMap := bpfcache.NewFakeWorkloadMap(t)
	defer bpfcache.CleanupFakeWorkloadMap(workloadMap)

	p := NewProcessor(workloadMap)

	// Ensure LocalityInfo is nil (simulating no local workload has been processed yet)
	assert.Nil(t, p.locality.LocalityInfo)

	res := &service_discovery_v3.DeltaDiscoveryResponse{}

	// Create a service with locality LB (FAILOVER mode, which is the default for waypoints)
	localityLBScope := []workloadapi.LoadBalancing_Scope{
		workloadapi.LoadBalancing_REGION,
		workloadapi.LoadBalancing_ZONE,
		workloadapi.LoadBalancing_SUBZONE,
	}
	localityLoadBalancing := createLoadBalancing(workloadapi.LoadBalancing_FAILOVER, localityLBScope)
	svc := common.CreateFakeService("svc1", "10.240.10.1", "10.240.10.200", localityLoadBalancing)

	addr := serviceToAddress(svc)
	res.Resources = append(res.Resources, &service_discovery_v3.Resource{
		Resource: protoconv.MessageToAny(addr),
	})

	// Add a workload from a different node (simulating waypoint workload)
	// This workload arrives before any local workload, so LocalityInfo is still nil
	wl := createWorkload("waypoint1", "10.244.0.1", "other-node", workloadapi.NetworkMode_STANDARD, createLocality("r1", "z1", "s1"), "svc1")
	wlAddr := workloadToAddress(wl)
	res.Resources = append(res.Resources, &service_discovery_v3.Resource{
		Resource: protoconv.MessageToAny(wlAddr),
	})

	err := p.handleAddressTypeResponse(res)
	assert.NoError(t, err)

	// LocalityInfo should still be nil since no local workload was processed
	assert.Nil(t, p.locality.LocalityInfo)

	// Verify the workload is in the frontend map
	workloadID := checkFrontEndMap(t, wl.Addresses[0], p)

	// Verify the service is in the frontend map
	svcID := checkFrontEndMap(t, svc.Addresses[0].Address, p)

	// Verify the endpoint was added to the service
	// When LocalityInfo is nil, the workload should be added with the highest priority (0)
	var ek bpfcache.EndpointKey
	var ev bpfcache.EndpointValue
	ek.ServiceId = svcID
	ek.Prio = 0 // highest priority when LocalityInfo is nil
	ek.BackendIndex = 1
	err = p.bpf.EndpointLookup(&ek, &ev)
	assert.NoError(t, err, "Endpoint should exist in endpoint map with highest priority")
	assert.Equal(t, workloadID, ev.BackendUid)

	// Verify the endpoint count in the service map
	checkServiceMap(t, p, svcID, svc, 0, 1)

	hashNameClean(p)
}

// ---------------------------------------------------------------------------
// Tests for addWorkloadToService and deleteEndpoint consistency guarantees
// ---------------------------------------------------------------------------

// TestAddWorkloadToService_EndpointUpdateFailure verifies that when EndpointUpdate
// fails, EndpointCount in sv is not mutated and EndpointCache is not updated.
func TestAddWorkloadToService_EndpointUpdateFailure(t *testing.T) {
	workloadMap := bpfcache.NewFakeWorkloadMap(t)
	defer bpfcache.CleanupFakeWorkloadMap(workloadMap)

	p := NewProcessor(workloadMap)

	// Set up a service with one existing endpoint.
	svc := common.CreateFakeService("svc1", "10.240.10.1", "", createLoadBalancing(workloadapi.LoadBalancing_UNSPECIFIED_MODE, nil))
	if err := p.handleService(svc); err != nil {
		t.Fatalf("handleService: %v", err)
	}
	svcID := p.hashName.Hash(svc.ResourceName())

	wl1 := createWorkload("wl1", "10.244.0.1", "node1", workloadapi.NetworkMode_STANDARD, createLocality("r1", "z1", "s1"), "svc1")
	if err := p.handleWorkload(wl1); err != nil {
		t.Fatalf("handleWorkload wl1: %v", err)
	}

	// Snapshot state before the failing call.
	sk := bpfcache.ServiceKey{ServiceId: svcID}
	var svBefore bpfcache.ServiceValue
	if err := p.bpf.ServiceLookup(&sk, &svBefore); err != nil {
		t.Fatalf("ServiceLookup: %v", err)
	}
	endpointCountBefore := svBefore.EndpointCount[0]
	cacheCountBefore := len(p.EndpointCache.List(svcID))

	// Inject an EndpointUpdate failure by closing the endpoint BPF map.
	// addWorkloadToService is called directly so the failure is triggered on the
	// first BPF write (EndpointUpdate), before sv.EndpointCount is mutated.
	//
	// Invariant: after the failed call, sv.EndpointCount and EndpointCache must
	// be identical to their pre-call values.
	wl2ID := p.hashName.Hash("cluster0//Pod/default/wl2")
	var svCopy bpfcache.ServiceValue
	if err := p.bpf.ServiceLookup(&sk, &svCopy); err != nil {
		t.Fatalf("ServiceLookup copy: %v", err)
	}

	// Close the endpoint map to force EndpointUpdate to fail.
	workloadMap.KmEndpoint.Close()

	_, err := p.addWorkloadToService(&sk, &svCopy, wl2ID, 0)
	assert.Error(t, err, "expected error from addWorkloadToService when endpoint map is closed")

	// EndpointCount in the in-memory svCopy must be restored to its pre-call value.
	assert.Equal(t, endpointCountBefore, svCopy.EndpointCount[0],
		"sv.EndpointCount must not be mutated when EndpointUpdate fails")

	// EndpointCache must not have grown.
	assert.Equal(t, cacheCountBefore, len(p.EndpointCache.List(svcID)),
		"EndpointCache must not be updated when EndpointUpdate fails")

	hashNameClean(p)
}

// TestAddWorkloadToService_ServiceUpdateFailure verifies that when ServiceUpdate
// fails after a successful EndpointUpdate, the endpoint entry is rolled back from
// the BPF map and EndpointCache is not updated.
func TestAddWorkloadToService_ServiceUpdateFailure(t *testing.T) {
	workloadMap := bpfcache.NewFakeWorkloadMap(t)
	defer bpfcache.CleanupFakeWorkloadMap(workloadMap)

	p := NewProcessor(workloadMap)

	// Set up a service.
	svc := common.CreateFakeService("svc1", "10.240.10.1", "", createLoadBalancing(workloadapi.LoadBalancing_UNSPECIFIED_MODE, nil))
	if err := p.handleService(svc); err != nil {
		t.Fatalf("handleService: %v", err)
	}
	svcID := p.hashName.Hash(svc.ResourceName())

	sk := bpfcache.ServiceKey{ServiceId: svcID}
	var sv bpfcache.ServiceValue
	if err := p.bpf.ServiceLookup(&sk, &sv); err != nil {
		t.Fatalf("ServiceLookup: %v", err)
	}

	endpointCountBefore := sv.EndpointCount[0]
	cacheCountBefore := len(p.EndpointCache.List(svcID))
	endpointMapCountBefore := p.bpf.EndpointCount()

	// Close the service map to force ServiceUpdate to fail while EndpointUpdate succeeds.
	workloadMap.KmService.Close()

	wlID := p.hashName.Hash("cluster0//Pod/default/wl-test")
	_, err := p.addWorkloadToService(&sk, &sv, wlID, 0)
	assert.Error(t, err, "expected error from addWorkloadToService when service map is closed")

	// sv.EndpointCount must be restored to its pre-call value.
	assert.Equal(t, endpointCountBefore, sv.EndpointCount[0],
		"sv.EndpointCount must be restored after ServiceUpdate rollback")

	// EndpointCache must not have grown.
	assert.Equal(t, cacheCountBefore, len(p.EndpointCache.List(svcID)),
		"EndpointCache must not be updated when ServiceUpdate fails")

	// The endpoint map must not have grown (rollback must have deleted the entry).
	// Note: the endpoint map is still open so we can query it.
	assert.Equal(t, endpointMapCountBefore, p.bpf.EndpointCount(),
		"endpoint BPF map must be rolled back when ServiceUpdate fails")

	hashNameClean(p)
}

// TestAddWorkloadToService_EndpointCountConsistency verifies that after a sequence
// of successful addWorkloadToService calls the EndpointCount in the BPF service map
// always equals the number of entries in the BPF endpoint map for that service.
func TestAddWorkloadToService_EndpointCountConsistency(t *testing.T) {
	workloadMap := bpfcache.NewFakeWorkloadMap(t)
	defer bpfcache.CleanupFakeWorkloadMap(workloadMap)

	p := NewProcessor(workloadMap)

	svc := common.CreateFakeService("svc1", "10.240.10.1", "", createLoadBalancing(workloadapi.LoadBalancing_UNSPECIFIED_MODE, nil))
	if err := p.handleService(svc); err != nil {
		t.Fatalf("handleService: %v", err)
	}
	svcID := p.hashName.Hash(svc.ResourceName())

	workloads := []*workloadapi.Workload{
		createWorkload("wl1", "10.244.0.1", "node1", workloadapi.NetworkMode_STANDARD, createLocality("r1", "z1", "s1"), "svc1"),
		createWorkload("wl2", "10.244.0.2", "node1", workloadapi.NetworkMode_STANDARD, createLocality("r1", "z1", "s1"), "svc1"),
		createWorkload("wl3", "10.244.0.3", "node1", workloadapi.NetworkMode_STANDARD, createLocality("r1", "z1", "s1"), "svc1"),
	}

	for i, wl := range workloads {
		if err := p.handleWorkload(wl); err != nil {
			t.Fatalf("handleWorkload wl%d: %v", i+1, err)
		}

		// After each insertion the BPF service EndpointCount must equal the number
		// of endpoint entries in the BPF endpoint map for this service.
		sk := bpfcache.ServiceKey{ServiceId: svcID}
		var sv bpfcache.ServiceValue
		if err := p.bpf.ServiceLookup(&sk, &sv); err != nil {
			t.Fatalf("ServiceLookup after wl%d: %v", i+1, err)
		}
		actualEndpoints := p.bpf.GetAllEndpointsForService(svcID)
		assert.Equal(t, int(sv.EndpointCount[0]), len(actualEndpoints),
			"EndpointCount[0] must equal actual endpoint entries after adding wl%d", i+1)
	}

	hashNameClean(p)
}

// TestDeleteEndpoint_CountDecrementedBeforeSwap verifies that after deleteEndpoint
// the service EndpointCount is decremented and the endpoint map is compact.
func TestDeleteEndpoint_CountDecrementedBeforeSwap(t *testing.T) {
	workloadMap := bpfcache.NewFakeWorkloadMap(t)
	defer bpfcache.CleanupFakeWorkloadMap(workloadMap)

	p := NewProcessor(workloadMap)

	svc := common.CreateFakeService("svc1", "10.240.10.1", "", createLoadBalancing(workloadapi.LoadBalancing_UNSPECIFIED_MODE, nil))
	if err := p.handleService(svc); err != nil {
		t.Fatalf("handleService: %v", err)
	}
	svcID := p.hashName.Hash(svc.ResourceName())

	wl1 := createWorkload("wl1", "10.244.0.1", "node1", workloadapi.NetworkMode_STANDARD, createLocality("r1", "z1", "s1"), "svc1")
	wl2 := createWorkload("wl2", "10.244.0.2", "node1", workloadapi.NetworkMode_STANDARD, createLocality("r1", "z1", "s1"), "svc1")
	wl3 := createWorkload("wl3", "10.244.0.3", "node1", workloadapi.NetworkMode_STANDARD, createLocality("r1", "z1", "s1"), "svc1")

	for _, wl := range []*workloadapi.Workload{wl1, wl2, wl3} {
		if err := p.handleWorkload(wl); err != nil {
			t.Fatalf("handleWorkload: %v", err)
		}
	}

	// Verify initial state: 3 endpoints.
	checkServiceMap(t, p, svcID, svc, 0, 3)
	assert.Equal(t, 3, len(p.bpf.GetAllEndpointsForService(svcID)))

	// Delete wl1 (the first workload added, BackendIndex=1).
	p.handleRemovedAddresses([]string{wl1.ResourceName()})

	// After deletion: EndpointCount must be 2 and the endpoint map must have 2 entries.
	checkServiceMap(t, p, svcID, svc, 0, 2)
	remaining := p.bpf.GetAllEndpointsForService(svcID)
	assert.Equal(t, 2, len(remaining),
		"endpoint map must have exactly 2 entries after deleting one of three")

	// The deleted workload must not appear in the endpoint map.
	wl1ID := p.hashName.Hash(wl1.ResourceName())
	for _, ep := range remaining {
		assert.NotEqual(t, wl1ID, ep.BackendUid,
			"deleted workload must not appear in endpoint map")
	}

	// EndpointCache must also reflect the deletion.
	cacheEndpoints := p.EndpointCache.List(svcID)
	assert.Equal(t, 2, len(cacheEndpoints),
		"EndpointCache must have 2 entries after deletion")

	hashNameClean(p)
}

// TestDeleteEndpoint_DeleteLastEntry verifies that deleting the last (and only)
// endpoint of a service leaves EndpointCount at 0 and the endpoint map empty.
func TestDeleteEndpoint_DeleteLastEntry(t *testing.T) {
	workloadMap := bpfcache.NewFakeWorkloadMap(t)
	defer bpfcache.CleanupFakeWorkloadMap(workloadMap)

	p := NewProcessor(workloadMap)

	svc := common.CreateFakeService("svc1", "10.240.10.1", "", createLoadBalancing(workloadapi.LoadBalancing_UNSPECIFIED_MODE, nil))
	if err := p.handleService(svc); err != nil {
		t.Fatalf("handleService: %v", err)
	}
	svcID := p.hashName.Hash(svc.ResourceName())

	wl := createWorkload("wl1", "10.244.0.1", "node1", workloadapi.NetworkMode_STANDARD, createLocality("r1", "z1", "s1"), "svc1")
	if err := p.handleWorkload(wl); err != nil {
		t.Fatalf("handleWorkload: %v", err)
	}

	checkServiceMap(t, p, svcID, svc, 0, 1)

	p.handleRemovedAddresses([]string{wl.ResourceName()})

	checkServiceMap(t, p, svcID, svc, 0, 0)
	assert.Equal(t, 0, len(p.bpf.GetAllEndpointsForService(svcID)),
		"endpoint map must be empty after deleting the only endpoint")
	assert.Equal(t, 0, len(p.EndpointCache.List(svcID)),
		"EndpointCache must be empty after deleting the only endpoint")

	hashNameClean(p)
}

// TestDeleteEndpoint_EndpointCountServiceMapConsistency verifies that after a
// sequence of add/delete operations the BPF service EndpointCount always equals
// the number of entries in the BPF endpoint map.
func TestDeleteEndpoint_EndpointCountServiceMapConsistency(t *testing.T) {
	workloadMap := bpfcache.NewFakeWorkloadMap(t)
	defer bpfcache.CleanupFakeWorkloadMap(workloadMap)

	p := NewProcessor(workloadMap)

	svc := common.CreateFakeService("svc1", "10.240.10.1", "", createLoadBalancing(workloadapi.LoadBalancing_UNSPECIFIED_MODE, nil))
	if err := p.handleService(svc); err != nil {
		t.Fatalf("handleService: %v", err)
	}
	svcID := p.hashName.Hash(svc.ResourceName())

	workloads := []*workloadapi.Workload{
		createWorkload("wl1", "10.244.0.1", "node1", workloadapi.NetworkMode_STANDARD, createLocality("r1", "z1", "s1"), "svc1"),
		createWorkload("wl2", "10.244.0.2", "node1", workloadapi.NetworkMode_STANDARD, createLocality("r1", "z1", "s1"), "svc1"),
		createWorkload("wl3", "10.244.0.3", "node1", workloadapi.NetworkMode_STANDARD, createLocality("r1", "z1", "s1"), "svc1"),
		createWorkload("wl4", "10.244.0.4", "node1", workloadapi.NetworkMode_STANDARD, createLocality("r1", "z1", "s1"), "svc1"),
	}

	for _, wl := range workloads {
		if err := p.handleWorkload(wl); err != nil {
			t.Fatalf("handleWorkload %s: %v", wl.Name, err)
		}
	}

	assertConsistent := func(label string) {
		sk := bpfcache.ServiceKey{ServiceId: svcID}
		var sv bpfcache.ServiceValue
		if err := p.bpf.ServiceLookup(&sk, &sv); err != nil {
			t.Fatalf("%s: ServiceLookup: %v", label, err)
		}
		actual := p.bpf.GetAllEndpointsForService(svcID)
		assert.Equal(t, int(sv.EndpointCount[0]), len(actual),
			"%s: EndpointCount[0] must equal actual endpoint entries", label)
		assert.Equal(t, len(actual), len(p.EndpointCache.List(svcID)),
			"%s: EndpointCache count must equal BPF endpoint map count", label)
	}

	assertConsistent("after 4 adds")

	// Delete in various orders to exercise the swap logic.
	p.handleRemovedAddresses([]string{workloads[1].ResourceName()}) // delete wl2 (middle)
	assertConsistent("after deleting wl2")

	p.handleRemovedAddresses([]string{workloads[3].ResourceName()}) // delete wl4 (last)
	assertConsistent("after deleting wl4")

	p.handleRemovedAddresses([]string{workloads[0].ResourceName()}) // delete wl1 (first)
	assertConsistent("after deleting wl1")

	p.handleRemovedAddresses([]string{workloads[2].ResourceName()}) // delete wl3 (only remaining)
	assertConsistent("after deleting wl3")

	hashNameClean(p)
}

// TestAddWorkloadToService_NewWorkloadAfterDeletionSucceeds verifies that adding a
// new workload to a service after a previous workload has been deleted leaves the
// service endpoint count and BPF maps in a consistent state.
func TestAddWorkloadToService_NewWorkloadAfterDeletionSucceeds(t *testing.T) {
	workloadMap := bpfcache.NewFakeWorkloadMap(t)
	defer bpfcache.CleanupFakeWorkloadMap(workloadMap)

	p := NewProcessor(workloadMap)

	svc := common.CreateFakeService("svc1", "10.240.10.1", "", createLoadBalancing(workloadapi.LoadBalancing_UNSPECIFIED_MODE, nil))
	if err := p.handleService(svc); err != nil {
		t.Fatalf("handleService: %v", err)
	}
	svcID := p.hashName.Hash(svc.ResourceName())

	wl := createWorkload("wl1", "10.244.0.1", "node1", workloadapi.NetworkMode_STANDARD, createLocality("r1", "z1", "s1"), "svc1")

	// Add the first workload.
	if err := p.handleWorkload(wl); err != nil {
		t.Fatalf("first handleWorkload: %v", err)
	}
	checkServiceMap(t, p, svcID, svc, 0, 1)

	// Remove the first workload.
	p.handleRemovedAddresses([]string{wl.ResourceName()})
	checkServiceMap(t, p, svcID, svc, 0, 0)

	// Add a distinct second workload.  This is not a retry of wl1 — it has a
	// different name and IP — but the service must still reach a consistent state.
	wl2 := createWorkload("wl1-retry", "10.244.0.2", "node1", workloadapi.NetworkMode_STANDARD, createLocality("r1", "z1", "s1"), "svc1")
	if err := p.handleWorkload(wl2); err != nil {
		t.Fatalf("second handleWorkload: %v", err)
	}
	checkServiceMap(t, p, svcID, svc, 0, 1)
	assert.Equal(t, 1, len(p.bpf.GetAllEndpointsForService(svcID)),
		"endpoint map must have exactly 1 entry after adding second workload")

	hashNameClean(p)
}

// ---------------------------------------------------------------------------
// Guard and failure-path tests for addWorkloadToService and deleteEndpoint
// ---------------------------------------------------------------------------

// TestAddWorkloadToService_InvalidPriority verifies that a priority value at or
// above bpf.PrioCount is rejected before any BPF map access occurs.
func TestAddWorkloadToService_InvalidPriority(t *testing.T) {
	workloadMap := bpfcache.NewFakeWorkloadMap(t)
	defer bpfcache.CleanupFakeWorkloadMap(workloadMap)

	p := NewProcessor(workloadMap)

	svc := common.CreateFakeService("svc1", "10.240.10.1", "", createLoadBalancing(workloadapi.LoadBalancing_UNSPECIFIED_MODE, nil))
	if err := p.handleService(svc); err != nil {
		t.Fatalf("handleService: %v", err)
	}
	svcID := p.hashName.Hash(svc.ResourceName())

	sk := bpfcache.ServiceKey{ServiceId: svcID}
	var sv bpfcache.ServiceValue
	if err := p.bpf.ServiceLookup(&sk, &sv); err != nil {
		t.Fatalf("ServiceLookup: %v", err)
	}

	wlID := p.hashName.Hash("cluster0//Pod/default/wl-prio")

	// bpf.PrioCount is the exclusive upper bound; passing it must return an error.
	_, err := p.addWorkloadToService(&sk, &sv, wlID, bpfcache.PrioCount)
	assert.Error(t, err, "expected error for priority == PrioCount")
	assert.Contains(t, err.Error(), "priority")

	// A value well above the limit must also be rejected.
	_, err = p.addWorkloadToService(&sk, &sv, wlID, bpfcache.PrioCount+10)
	assert.Error(t, err, "expected error for priority >> PrioCount")

	// EndpointCount must be untouched.
	assert.Equal(t, uint32(0), sv.EndpointCount[0],
		"sv.EndpointCount must not be mutated on invalid priority")

	hashNameClean(p)
}

// TestAddWorkloadToService_ServiceUpdateFailure_RollbackDeleteAlsoFails documents
// an unreachable branch in the current fake map infrastructure.
//
// To trigger this path, addWorkloadToService must observe:
//  1. EndpointUpdate succeeds (endpoint map open)
//  2. ServiceUpdate fails (service map closed)
//  3. rollback EndpointDelete fails (endpoint map closed)
//
// With the current synchronous fake maps, we cannot transition endpoint-map state
// between (1) and (3) inside a single addWorkloadToService call without changing
// production code or fake map internals, so this path is intentionally skipped.
func TestAddWorkloadToService_ServiceUpdateFailure_RollbackDeleteAlsoFails(t *testing.T) {
	t.Skip("requires mid-call endpoint map state transition not possible with current fake map implementation")
}

// TestDeleteEndpoint_InvalidPrio verifies that ek.Prio >= bpf.PrioCount is
// rejected before any BPF map access.
func TestDeleteEndpoint_InvalidPrio(t *testing.T) {
	workloadMap := bpfcache.NewFakeWorkloadMap(t)
	defer bpfcache.CleanupFakeWorkloadMap(workloadMap)

	p := NewProcessor(workloadMap)

	ek := bpfcache.EndpointKey{ServiceId: 1, Prio: bpfcache.PrioCount, BackendIndex: 1}
	ev := bpfcache.EndpointValue{BackendUid: 42}
	sv := bpfcache.ServiceValue{}
	sv.EndpointCount[0] = 1 // valid for prio 0, but ek.Prio is out of range
	sk := bpfcache.ServiceKey{ServiceId: 1}

	err := p.deleteEndpoint(ek, ev, sv, sk)
	assert.Error(t, err, "expected error for Prio == PrioCount")
	assert.Contains(t, err.Error(), "Prio")
}

// TestDeleteEndpoint_ZeroEndpointCount verifies that the EndpointCount == 0 guard
// fires before any BPF map write.
func TestDeleteEndpoint_ZeroEndpointCount(t *testing.T) {
	workloadMap := bpfcache.NewFakeWorkloadMap(t)
	defer bpfcache.CleanupFakeWorkloadMap(workloadMap)

	p := NewProcessor(workloadMap)

	ek := bpfcache.EndpointKey{ServiceId: 1, Prio: 0, BackendIndex: 1}
	ev := bpfcache.EndpointValue{BackendUid: 42}
	sv := bpfcache.ServiceValue{} // EndpointCount[0] == 0
	sk := bpfcache.ServiceKey{ServiceId: 1}

	err := p.deleteEndpoint(ek, ev, sv, sk)
	assert.Error(t, err, "expected error when EndpointCount is 0")
	assert.Contains(t, err.Error(), "EndpointCount")
}

// TestDeleteEndpoint_InvalidBackendIndex verifies both invalid BackendIndex cases:
// BackendIndex == 0 and BackendIndex > EndpointCount.
func TestDeleteEndpoint_InvalidBackendIndex(t *testing.T) {
	workloadMap := bpfcache.NewFakeWorkloadMap(t)
	defer bpfcache.CleanupFakeWorkloadMap(workloadMap)

	p := NewProcessor(workloadMap)

	sv := bpfcache.ServiceValue{}
	sv.EndpointCount[0] = 3
	sk := bpfcache.ServiceKey{ServiceId: 1}
	ev := bpfcache.EndpointValue{BackendUid: 42}

	// BackendIndex == 0 is invalid (indices start at 1).
	ek := bpfcache.EndpointKey{ServiceId: 1, Prio: 0, BackendIndex: 0}
	err := p.deleteEndpoint(ek, ev, sv, sk)
	assert.Error(t, err, "expected error for BackendIndex == 0")
	assert.Contains(t, err.Error(), "BackendIndex")

	// BackendIndex > EndpointCount is out of range.
	ek.BackendIndex = 4 // EndpointCount[0] == 3
	err = p.deleteEndpoint(ek, ev, sv, sk)
	assert.Error(t, err, "expected error for BackendIndex > EndpointCount")
	assert.Contains(t, err.Error(), "BackendIndex")
}

// TestDeleteEndpoint_SwapFailure_RestoreSucceeds verifies that when EndpointSwap
// fails but the subsequent ServiceUpdate to restore EndpointCount succeeds, the
// function returns the original swap error and the service map count is restored.
func TestDeleteEndpoint_SwapFailure_RestoreSucceeds(t *testing.T) {
	workloadMap := bpfcache.NewFakeWorkloadMap(t)
	defer bpfcache.CleanupFakeWorkloadMap(workloadMap)

	p := NewProcessor(workloadMap)

	// Set up a service with one endpoint so the BPF maps are in a valid state.
	svc := common.CreateFakeService("svc1", "10.240.10.1", "", createLoadBalancing(workloadapi.LoadBalancing_UNSPECIFIED_MODE, nil))
	if err := p.handleService(svc); err != nil {
		t.Fatalf("handleService: %v", err)
	}
	svcID := p.hashName.Hash(svc.ResourceName())

	wl := createWorkload("wl1", "10.244.0.1", "node1", workloadapi.NetworkMode_STANDARD, createLocality("r1", "z1", "s1"), "svc1")
	if err := p.handleWorkload(wl); err != nil {
		t.Fatalf("handleWorkload: %v", err)
	}

	// Read the current service and endpoint state.
	sk := bpfcache.ServiceKey{ServiceId: svcID}
	var sv bpfcache.ServiceValue
	if err := p.bpf.ServiceLookup(&sk, &sv); err != nil {
		t.Fatalf("ServiceLookup: %v", err)
	}
	wlID := p.hashName.Hash(wl.ResourceName())
	ek := bpfcache.EndpointKey{ServiceId: svcID, Prio: 0, BackendIndex: 1}
	ev := bpfcache.EndpointValue{BackendUid: wlID}

	originalCount := sv.EndpointCount[0] // == 1

	// Close the endpoint map so EndpointSwap fails (it needs to look up the last
	// entry).  The service map remains open so step 1 (ServiceUpdate to decrement
	// count) succeeds and the restore ServiceUpdate also succeeds.
	workloadMap.KmEndpoint.Close()

	err := p.deleteEndpoint(ek, ev, sv, sk)
	assert.Error(t, err, "expected error when EndpointSwap fails")

	// The service map EndpointCount must be restored to its original value.
	var svAfter bpfcache.ServiceValue
	if lookupErr := p.bpf.ServiceLookup(&sk, &svAfter); lookupErr != nil {
		t.Fatalf("ServiceLookup after swap failure: %v", lookupErr)
	}
	assert.Equal(t, originalCount, svAfter.EndpointCount[0],
		"EndpointCount must be restored after EndpointSwap failure")

	hashNameClean(p)
}

// TestDeleteEndpoint_SwapFailure_RestoreAlsoFails documents that the aggregated
// error path (EndpointSwap fails AND the restore ServiceUpdate also fails) cannot
// be triggered deterministically with the current fake BPF map infrastructure.
//
// The constraint: step 1 (ServiceUpdate to decrement count) and the restore
// ServiceUpdate both use the same service map handle.  There is no way to have
// the service map open for step 1 but closed for the restore within a single
// synchronous call without modifying production code.  The aggregated error
// branch is covered by code review and the error-wrapping logic itself.
func TestDeleteEndpoint_SwapFailure_RestoreAlsoFails(t *testing.T) {
	t.Skip("aggregated swap+restore failure requires mid-call map state injection; verified by code review")
}

// TestDeleteEndpoint_GhostEntryOnDeleteFailure verifies that when EndpointDelete
// (step 3) fails, deleteEndpoint still returns nil — the ghost entry is non-fatal.
// The service EndpointCount has already been decremented so the entry is unreachable.
func TestDeleteEndpoint_GhostEntryOnDeleteFailure(t *testing.T) {
	workloadMap := bpfcache.NewFakeWorkloadMap(t)
	defer bpfcache.CleanupFakeWorkloadMap(workloadMap)

	p := NewProcessor(workloadMap)

	// Use a single-endpoint service.  EndpointSwap with currentIndex == lastIndex == 1
	// is a no-op (see EndpointSwap implementation), so steps 1 and 2 complete
	// without touching the endpoint map.  Closing the endpoint map before the call
	// therefore only affects step 3 (EndpointDelete).
	svc := common.CreateFakeService("svc1", "10.240.10.1", "", createLoadBalancing(workloadapi.LoadBalancing_UNSPECIFIED_MODE, nil))
	if err := p.handleService(svc); err != nil {
		t.Fatalf("handleService: %v", err)
	}
	svcID := p.hashName.Hash(svc.ResourceName())

	wl := createWorkload("wl1", "10.244.0.1", "node1", workloadapi.NetworkMode_STANDARD, createLocality("r1", "z1", "s1"), "svc1")
	if err := p.handleWorkload(wl); err != nil {
		t.Fatalf("handleWorkload: %v", err)
	}

	sk := bpfcache.ServiceKey{ServiceId: svcID}
	var sv bpfcache.ServiceValue
	if err := p.bpf.ServiceLookup(&sk, &sv); err != nil {
		t.Fatalf("ServiceLookup: %v", err)
	}
	wlID := p.hashName.Hash(wl.ResourceName())
	ek := bpfcache.EndpointKey{ServiceId: svcID, Prio: 0, BackendIndex: 1}
	ev := bpfcache.EndpointValue{BackendUid: wlID}

	// Close the endpoint map.  deleteEndpoint will:
	//   step 1: decrement count to 0, ServiceUpdate (service map open) — succeeds.
	//   step 2: EndpointSwap(1, wlID, 1, svcID, 0) — currentIndex==lastIndex==1,
	//           lastIndex<=1 branch → no-op, returns nil (no endpoint map access).
	//   step 3: EndpointDelete(lastKey) — endpoint map closed → fails → logs error,
	//           returns nil (ghost entry is non-fatal).
	workloadMap.KmEndpoint.Close()

	err := p.deleteEndpoint(ek, ev, sv, sk)
	assert.NoError(t, err,
		"deleteEndpoint must return nil even when EndpointDelete fails (ghost entry is non-fatal)")

	// The service map EndpointCount must be 0 (step 1 succeeded).
	var svAfter bpfcache.ServiceValue
	if lookupErr := p.bpf.ServiceLookup(&sk, &svAfter); lookupErr != nil {
		t.Fatalf("ServiceLookup after ghost-entry test: %v", lookupErr)
	}
	assert.Equal(t, uint32(0), svAfter.EndpointCount[0],
		"EndpointCount must be 0 after successful step 1")

	hashNameClean(p)
}
