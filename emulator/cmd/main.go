// Command emulator serves the emulator of plugin-gcp-storage.
package main

import (
	"github.com/compliance-framework/ccf-plugin-harness/kit"

	emulator "github.com/compliance-framework/plugin-gcp-storage/emulator"
)

func main() { kit.Main(emulator.Contract, emulator.Register) }
