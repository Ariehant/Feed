// Caddy as released, without plugins. Built here so that fixes of Go and of the
// libraries do not have to wait for its next release: see go.mod.
package main

import (
	caddycmd "github.com/caddyserver/caddy/v2/cmd"

	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

func main() {
	caddycmd.Main()
}
