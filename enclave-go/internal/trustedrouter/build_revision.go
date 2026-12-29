package trustedrouter

// BuildRevision is the source commit of this image. The image build links it
// in, so it is part of what is measured: two commits never share a digest.
// It is empty in a local build.
var BuildRevision string
