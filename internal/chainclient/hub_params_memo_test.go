package chainclient

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cosmos/gogoproto/proto"

	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
)

// The Hub parameters are read once per committed height, and again at the next.
func TestHubParamsAreReadOncePerHeight(t *testing.T) {
	var mu sync.Mutex
	reads := map[string]int{}
	server := newABCITestServer(t, func(path, height string, _ []byte) (proto.Message, uint32, string) {
		mu.Lock()
		defer mu.Unlock()
		if !strings.HasSuffix(path, "/Params") {
			return nil, 5, "not found"
		}
		reads[height]++
		return &hubv1.QueryHubParamsResponse{Params: &hubv1.HubParamsV2{
			SchemaVersion: 2,
			Epoch:         &hubv1.EpochParamsV1{EpochLengthBlocks: 600},
			Service:       &hubv1.ServiceParamsV1{MinTaskLiability: &sharedv1.Amount{AtomicUnits: "1"}, MaxServiceMaterialExpiryBlocks: 10},
		}}, 0, ""
	})
	client := NewKeeperABCIClient(server.URL).EnableReadCache(time.Minute)
	ctx := context.Background()
	for _, height := range []uint64{900, 901} {
		if _, err := client.DispatchEpochAt(ctx, 300, height); err != nil {
			t.Fatal(err)
		}
		if _, err := client.WorkerLiabilityParamsAt(ctx, height); err != nil {
			t.Fatal(err)
		}
		if _, _, err := client.SupportSigningScopeAt(ctx, height); err != nil {
			t.Fatal(err)
		}
	}
	if len(reads) != 2 || reads["900"] != 1 || reads["901"] != 1 {
		t.Fatalf("Hub params reads by height = %v, want one at each of 900 and 901", reads)
	}
}
