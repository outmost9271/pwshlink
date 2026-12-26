//go:build bundled

package bundle

import _ "embed"

//go:embed assets/PowerShell-7.6.11-win-x64.zip
var windows []byte

const windowsHash = "6be9b24d7675e053209e4c7a388f01524d95c8eb083523b45ee40523d91a463a"

func ExtractServer(dir string) error { return unpack(dir, windows, windowsHash, true) }
