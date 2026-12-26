#!/usr/bin/env bash
# Build both standalone distributions on Linux x86-64. No system installation.
set -euo pipefail
cd "$(dirname -- "$0")/.."
export CGO_ENABLED=0 GOARCH=amd64
assets=internal/bundle/assets
mkdir -p "$assets/licenses" dist

fetch() {
  local name=$1 digest=$2 file="$assets/$1"
  if [[ ! -f $file ]]; then
    curl --fail --silent --show-error --location --proto '=https' --retry 2 \
      "https://github.com/PowerShell/PowerShell/releases/download/v7.6.11/$name" -o "$file.part"
    printf '%s  %s\n' "$digest" "$file.part" | sha256sum --check -
    mv -- "$file.part" "$file"
  fi
  printf '%s  %s\n' "$digest" "$file" | sha256sum --check -
}
fetch powershell-7.6.11-linux-x64.tar.gz 8c0150127a24e1d2058b725d205fde9c64217934f9ff7bb1b5e14ccc68a2d798
fetch PowerShell-7.6.11-win-x64.zip 6be9b24d7675e053209e4c7a388f01524d95c8eb083523b45ee40523d91a463a

go mod download
go mod verify
cp "$(go env GOROOT)/LICENSE" "$assets/licenses/Go.txt"
for name in crypto sys term; do
  cp "$(go list -m -f '{{.Dir}}' "golang.org/x/$name")/LICENSE" "$assets/licenses/x-$name.txt"
done

build=(go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w')
GOOS=linux   "${build[@]}" -o "$assets/ssh-linux-amd64" ./cmd/ssh-transport
GOOS=linux   "${build[@]}" -tags bundled -o dist/pwsh ./cmd/pwsh
GOOS=windows "${build[@]}" -tags bundled -o dist/pwsh-server.exe ./cmd/pwsh-server
GOOS=windows "${build[@]}" -o dist/pwsh-users.exe ./cmd/pwsh-users
(cd dist && sha256sum pwsh pwsh-server.exe pwsh-users.exe | tee SHA256SUMS)
