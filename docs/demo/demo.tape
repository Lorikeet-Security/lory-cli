# Terminal demo for the README. Re-record from the repo root with:
#   go build -o /tmp/lory-demo-bin/lory ./cmd/lory && PATH=/tmp/lory-demo-bin:$PATH vhs docs/demo/demo.tape
# Reviews the deliberately vulnerable example app from lory-code-security-scanner
# on the anonymous tier, so no Talon login is needed to record it.
Output docs/demo/demo.gif
Set Shell bash
Set FontSize 16
Set Width 1400
Set Height 760
Set Padding 24
Set WindowBar Colorful
Set TypingSpeed 55ms

Hide
Type "rm -rf /tmp/lcs /tmp/acme-api && git clone -q --depth 1 https://github.com/Lorikeet-Security/lory-code-security-scanner /tmp/lcs && cp -r /tmp/lcs/examples/vulnerable-app /tmp/acme-api && rm /tmp/acme-api/README.md && cd /tmp/acme-api && export PS1='$ ' && clear"
Enter
Sleep 4s
Show

Type "lory review ."
Sleep 400ms
Enter
Sleep 12s
