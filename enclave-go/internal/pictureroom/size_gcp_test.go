//go:build cloud_gcp

package pictureroom

import "testing"

func TestTheRoomFitsAMachineOf16GB(t *testing.T) {
	if Size != 4_294_967_296 {
		t.Fatal(int64(Size))
	}
}
