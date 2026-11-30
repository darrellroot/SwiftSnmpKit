# Running the agent tests against a local SNMP agent

`SnmpAgentTests` normally needs a real SNMP agent on your network. This
script runs them against a `snmpd` on your own machine instead, so anyone
with net-snmp can run them.

```bash
scripts/test-agent/run-agent-tests.sh
```

The script:

1. Writes a test `snmpd` configuration to a temporary directory. It
   allows SNMPv2c community `public` and three SNMPv3 users used by the
   tests (`ciscouser`, `ciscoauth`, `ciscoprivuser`).
2. Starts `snmpd` on `udp:127.0.0.1:16161` (override with
   `SWIFTSNMPKIT_TEST_PORT`). It does not need root.
3. Runs `swift test --filter SnmpAgentTests` against it.
4. Stops `snmpd` and removes the temporary directory, even if the tests fail.

## Requirements

- macOS: `snmpd` and the `snmpget` tool ship with the system at
  `/usr/sbin/snmpd`. Nothing to install.
- Linux: install the net-snmp package (for example `apt install snmpd snmp`).
  If `snmpd` is not on your path, set `SNMPD=/path/to/snmpd`.

## Environment variables

| Variable | Default | Meaning |
| --- | --- | --- |
| `SWIFTSNMPKIT_TEST_PORT` | `16161` | UDP port for the test agent |
| `SNMPD` | auto | Path to `snmpd` |
| `SWIFTSNMPKIT_TEST_MAX_SECONDS` | `1.0` (local runner) | Limit for the timing tests |

`SnmpAgentTests` also reads these variables, so you can point it at any
agent without the script:

| Variable | Default in the tests | Meaning |
| --- | --- | --- |
| `SWIFTSNMPKIT_TEST_AGENT` | `192.168.4.120` | Agent host or IP |
| `SWIFTSNMPKIT_TEST_PORT` | `161` | Agent UDP port |
| `SWIFTSNMPKIT_TEST_SKIP_SHA256` | unset | Set to `1` if the agent has no `cisco256` SHA-256 user |
| `SWIFTSNMPKIT_TEST_MAX_SECONDS` | `0.2` | Limit for the timing tests |

## Notes

- The timing tests assert that a request finishes within a limit. The
  default of 0.2 s is tuned for a lab network. On loopback, the local
  runner measured about 0.4 s for the first SNMPv3 request, so the script
  uses a 1.0 s limit. Timing on loopback is not a meaningful check of the library.
- The SHA-256 user (`cisco256`) is not in the local configuration. The
  script sets `SWIFTSNMPKIT_TEST_SKIP_SHA256=1`, so that test case is skipped.
  SHA-256 is still covered only by the lab agent.
- Run the script with the same arguments you would give `swift test`, for
  example `scripts/test-agent/run-agent-tests.sh --filter testV2Get1`.
