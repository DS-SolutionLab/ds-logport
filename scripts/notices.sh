#!/bin/sh
set -eu
printf 'Go runtime %s\n' "$(go version)"
cat "$(go env GOROOT)/LICENSE"
go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/ds-logport > /tmp/modules
sort -u /tmp/modules | while read -r name version dir; do
  test -n "$name" || continue
  license="$dir/LICENSE"
  if ! test -s "$license"; then license="$dir/LICENSE.txt"; fi
  test -s "$license" || exit 1
  printf '\n\n%s %s\n' "$name" "$version"
  cat "$license"
  for f in "$dir"/NOTICE*; do
    if test -f "$f"; then cat "$f"; fi
  done
done

printf '\n\nBundled system components (Alpine Linux build packages)\n'
apk list --installed musl ca-certificates
cat <<'NOTE'

ca-certificates (/etc/ssl/certs/ca-certificates.crt): Mozilla CA certificate data,
Mozilla Public License 2.0 (https://mozilla.org/MPL/2.0/). Source code:
https://hg.mozilla.org/projects/nss/ and https://gitlab.alpinelinux.org/alpine/ca-certificates

SQLite (compiled into github.com/mattn/go-sqlite3): public domain,
https://sqlite.org/copyright.html

musl libc (statically linked): Copyright (c) 2005-2020 Rich Felker, et al.
Complete list of copyright holders: https://git.musl-libc.org/cgit/musl/tree/COPYRIGHT

Permission is hereby granted, free of charge, to any person obtaining
a copy of this software and associated documentation files (the
"Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
NOTE
printf '\n\nInter font (web/inter.woff2)\n'
cat web/inter-license.txt
