//go:build !cloud_gcp

package pictureroom

// Size is a quarter of the memory of a gateway on AWS or Azure. The largest
// picture the gateway takes fills it.
const Size = 1 << 30
