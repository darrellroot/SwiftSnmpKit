#!/bin/bash
#
# Runs the SnmpAgentTests against a local net-snmp agent (snmpd).
#
# The script writes a test snmpd configuration, starts snmpd on a
# non-standard UDP port, runs the tests, and stops snmpd again.
# Nothing needs to be installed beyond net-snmp (macOS ships it at
# /usr/sbin/snmpd; on Linux install the net-snmp package).
#
# Usage:
#   scripts/test-agent/run-agent-tests.sh [extra swift test arguments]
#
# Environment:
#   SWIFTSNMPKIT_TEST_PORT   UDP port for the test agent (default 16161)
#   SNMPD                    path to snmpd if it is not found automatically

set -u

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
port=${SWIFTSNMPKIT_TEST_PORT:-16161}

snmpd_bin=${SNMPD:-}
if [ -z "$snmpd_bin" ]; then
    if command -v snmpd >/dev/null 2>&1; then
        snmpd_bin=$(command -v snmpd)
    elif [ -x /usr/sbin/snmpd ]; then
        snmpd_bin=/usr/sbin/snmpd
    else
        echo "snmpd not found. Install net-snmp or set SNMPD to its path." >&2
        exit 2
    fi
fi

state=$(mktemp -d "${TMPDIR:-/tmp}/swiftsnmpkit-agent.XXXXXX")
persist="$state/persist"
conf="$state/snmpd.conf"
pidfile="$state/snmpd.pid"
mkdir -p "$persist"

cat > "$conf" <<CONF
# Test agent for SwiftSnmpKit. Loopback only.
rocommunity public 127.0.0.1
sysName swiftsnmpkit-test-agent
sysDescr SwiftSnmpKit local test agent
sysLocation local
sysContact test@localhost

# SNMPv3 users used by SnmpAgentTests (see testUsers there).
createUser ciscouser
rouser ciscouser noauth
createUser ciscoauth SHA "authkey1auth"
rouser ciscoauth
createUser ciscoprivuser SHA "authpassword" AES "privpassword"
rouser ciscoprivuser
CONF

stop_agent() {
    if [ -f "$pidfile" ]; then
        pid=$(cat "$pidfile")
        kill "$pid" 2>/dev/null
        # wait briefly for a clean exit
        i=0
        while kill -0 "$pid" 2>/dev/null && [ $i -lt 20 ]; do
            sleep 0.1
            i=$((i + 1))
        done
        kill -9 "$pid" 2>/dev/null
    fi
    rm -rf "$state"
}
trap stop_agent EXIT INT TERM

# snmpd writes its persistent state (engine ID, boots) here, so the
# directory must be writable by the current user.
NET_SNMP_PERSISTENT_DIR="$persist" "$snmpd_bin" -f -Lo -C -c "$conf" \
    -p "$pidfile" "udp:127.0.0.1:$port" > "$state/snmpd.log" 2>&1 &

# wait until the agent answers
ready=0
i=0
while [ $i -lt 50 ]; do
    if snmpget -v2c -c public -t 1 -r 0 "127.0.0.1:$port" 1.3.6.1.2.1.1.5.0 >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 0.2
    i=$((i + 1))
done
if [ $ready -ne 1 ]; then
    echo "test agent did not answer on udp:127.0.0.1:$port. snmpd log:" >&2
    cat "$state/snmpd.log" >&2
    exit 3
fi
echo "test agent running on udp:127.0.0.1:$port"

cd "$root" || exit 4
SWIFTSNMPKIT_TEST_AGENT=127.0.0.1 \
SWIFTSNMPKIT_TEST_PORT="$port" \
SWIFTSNMPKIT_TEST_SKIP_SHA256=1 \
SWIFTSNMPKIT_TEST_MAX_SECONDS=${SWIFTSNMPKIT_TEST_MAX_SECONDS:-1.0} \
swift test --filter SnmpAgentTests "$@"
status=$?
exit $status
