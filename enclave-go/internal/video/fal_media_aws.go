//go:build cloud_aws

package video

// Nitro has no fal.media tunnel. Never queue a job whose result we cannot fetch.
const falMediaAvailable = false
