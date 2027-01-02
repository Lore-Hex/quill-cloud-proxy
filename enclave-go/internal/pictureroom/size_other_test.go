//go:build !cloud_gcp

package pictureroom

import "testing"

func TestTheRoomFitsAMachineOf4GB(t *testing.T) {
	if Size != 1_073_741_824 {
		t.Fatal(int64(Size))
	}
}
