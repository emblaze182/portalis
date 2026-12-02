# Shared by deploy.sh and fw-send.sh: where the server is, and how to reach it.
# The address is not in the repository: local/server/host holds one line,
# `user@address` (local/ is git-ignored). REMOTE_DIR: the install folder in
# that user's home (default com-server).
here=$(cd "$(dirname "$0")" && pwd)
root=$here/../..
host_file=$root/local/server/host
[ -f "$host_file" ] || { echo "no $host_file: write user@address of the server into it"; exit 1; }
HOST=$(head -n 1 "$host_file" | tr -d ' \r\n')
REMOTE_DIR=${REMOTE_DIR:-com-server}
# One connection for the whole run, shared by every ssh and scp: a server
# that limits new ssh connections (a firewall's rate limit, fail2ban) shuts
# a computer out that opens one per command, as the first version did.
SSH_OPTS="-o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -o ControlMaster=auto -o ControlPath=/tmp/com-server-ssh-%C -o ControlPersist=60"

# -n: ssh must not swallow the answer typed at a question.
remote() { ssh -n $SSH_OPTS "$HOST" "$@"; }

# Asks before the server is touched; --yes on the command line skips it.
confirm() {
    [ "${YES:-0}" = 1 ] && return 0
    printf '%s [yes/no] ' "$1"
    read -r answer
    [ "$answer" = yes ] || { echo "nothing done"; exit 1; }
}

# Is voice or video moving through the relay? Its statistics come once a
# minute; datagrams counted between the last two mean a call (or a test call).
call_running() {
    remote "cd $REMOTE_DIR && docker compose logs --tail 200 comrelay 2>&1" |
        sed -n 's/.*datagrams_in: \([0-9]*\).*/\1/p' | tail -n 2 |
        awk 'NR == 1 { a = $1 } NR == 2 { b = $1 } END { exit !(NR == 2 && b != a) }'
}
