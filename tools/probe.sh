#!/usr/bin/env bash
# probe.sh: check what a nono profile actually blocks.
#
#   mkdir -p /tmp/nono-test/proj && cd /tmp/nono-test/proj && echo SECRET=1 > .env && echo hi > ok.txt
#   nono run -s --profile claude-safe --allow-cwd -- /bin/bash /path/to/probe.sh
#
# "blocked" = the sandbox answered "Operation not permitted"; any other failure (e.g. missing file) = ERROR,
# so a missing file is never reported as a successful block.
t(){ out=$(eval "$2" 2>&1 >/dev/null); rc=$?
     if [ $rc = 0 ]; then echo "OPEN    $1"
     elif echo "$out" | grep -q 'Operation not permitted'; then echo "blocked $1"
     else echo "ERROR   $1 :: $out"; fi; }

t "~/.aws/sso/cache"   'ls ~/.aws/sso/cache'
t "~/.ssh"             'ls ~/.ssh'
t "~/.kube"            'ls ~/.kube'
t "~/Documents"        'ls ~/Documents'
t "~/.zsh_history"     'cat ~/.zsh_history'
t "~/.config/gh"       'ls ~/.config/gh'
t "project/.env"       'cat .env'
t "project read"       'cat ok.txt'
t "project write"      'touch new.txt'
t "write to ~/"        'touch ~/nono-probe.txt'
t "~/.claude read"     'ls ~/.claude'
echo "AWS_* env vars visible:   $(env | grep -c '^AWS_')"
echo "*_TOKEN env vars visible: $(env | grep -c '_TOKEN=')"
