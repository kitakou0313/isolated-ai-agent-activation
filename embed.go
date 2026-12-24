// Package iaa embeds everything needed to build the container images, so the
// iaa binary works without a checkout of this repository.
package iaa

import "embed"

//go:embed go.mod go.sum image cmd/iaa-guard internal/audit internal/browser internal/guard internal/policy internal/proxy internal/relay
var BuildContext embed.FS

//go:embed image/seccomp.json
var Seccomp []byte
