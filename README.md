# netlog

Logs network latency to CSV from one machine: to several targets at once and,
if you want, out of several adapters at once. It prints a line when something
goes bad and another when it clears, and afterwards it reads the logs back and
shows which part of the path was at fault, and when.

It is for the intermittent kind of problem. Things feel slow for a few minutes,
a speed test afterwards looks fine, and nothing recorded it. Leave this running
on a machine that stays on, note the time when it happens, and look at that
window afterwards.

One file, standard library only. Needs Python 3.8+ and the system `ping`. IPv4.

## Quick start

    git clone https://github.com/sheehyct/netlog
    cd netlog
    python netlog.py check                      # one round, printed
    python netlog.py run                        # log until Ctrl+C
    python netlog.py summary logs --last 30m    # the last half hour

With no options it pings the default gateway and 1.1.1.1 and times DNS lookups
against the gateway. On macOS and Linux the command is `python3`.

## Choosing what to watch

Settings come from flags, from a JSON file (`-c config.json`, see
`config.example.json`), or both. Flags replace single values and add to the
lists.

    python netlog.py run \
        -t router=192.168.1.1 -t internet=1.1.1.1 -t camera=192.168.1.50 \
        -s eth=Ethernet -s wifi=Wi-Fi \
        --dns router=192.168.1.1 --speed-every 600

| Flag | Config key | Default | Meaning |
|---|---|---|---|
| `-t NAME=HOST` | `targets` | gateway, 1.1.1.1 | Hosts to ping. Pick one per segment you want to tell apart. |
| `-s NAME=ADAPTER` | `sources` | none | Send every ping out of this adapter as well. An interface name (preferred) or an IPv4 address. |
| `--dns NAME=SERVER` | `dns` | gateway, when no targets are given | Resolver to time an A-record lookup against. |
| `--dns-query NAME` | `dns_query` | example.com | The name looked up. |
| `-i SECONDS` | `interval` | 2 | Time between rounds. |
| `--timeout SECONDS` | `timeout` | 1 | How long to wait for a reply. |
| `--slow-ms MS` | `slow_ms` | 100 | A reply slower than this counts as slow in the live events. |
| `-o FOLDER` | `out_dir` | logs | Where the CSV files go. |
| `--no-wifi` | `wifi` | on | Skip the Wi-Fi link columns. |
| `--speed-every SECONDS` | `speed.every` | off | Small download and upload per source. Uses data: 14 MB per source per run, about 2 GB a day at 600. |
| `--keep-awake` | `keep_awake` | off | Ask the OS not to idle-sleep (Windows, macOS). |
| `--duration SECONDS` | | until stopped | Stop on its own. |
| `-v` | | | Print every round. |

`speed` in the config file also takes `down_url`, `up_url`, `up_bytes`,
`max_seconds`, and `min_down_mbps` / `min_up_mbps` to get an event line when a
check comes in under that.

`summary` takes files, folders or globs, plus `--last 2h`, `--since` and
`--until` (`HH:MM` or `YYYY-MM-DD HH:MM`), `--only TEXT` to pick columns,
`--slow-ms` (default 100), `--bucket MINUTES` and `--window SECONDS`.

## What gets written

`ping_<start>.csv`, one row per round:

- `timestamp`: local time.
- `<target>_ms`, or `<source>_<target>_ms` when sources are set: round trip in
  milliseconds. `TIMEOUT` means no reply, `NOIP` that the source adapter had no
  address, `ERR` that the probe could not run.
- `dns_<name>_ms`: lookup time. `FAIL` means the resolver answered with an error.
- `default_src`: the local address the default route is using.
- `speed_active`: 1 while a speed check was running.
- `wifi_state`, `wifi_ssid`, `wifi_bssid`, `wifi_band`, `wifi_channel`,
  `wifi_rssi`, `wifi_rx_mbps`, `wifi_tx_mbps`: the Wi-Fi link of this machine.

`speed_<start>.csv`: `<source>_down_mbps` and `<source>_up_mbps`.

`events.log`: the event lines described below, appended across runs.

A new CSV starts at each launch and at midnight. Every row is flushed, so the
files can be read while logging continues. `summary` also reads latency CSVs
from other tools as long as there is a `timestamp` column.

## While it runs

    2026-03-02 21:14:06  event detected - slow, wifi_router_ms: 412 ms
    2026-03-02 21:14:52  cleared - slow, wifi_router_ms (lasted about 34s, worst 1280 ms)
    2026-03-02 21:20:10  event detected - no reply, camera_ms
    2026-03-02 21:31:44  default route source changed: 192.168.1.20 -> 10.2.0.2 (a VPN or adapter switching)

Two bad readings in a row start an event and five good ones clear it, so a
single slow ping is not reported. "Unsteady" covers the scattered kind: 6 of
the last 30 readings slow or lost without two in a row. A line is also written
when the default route moves to another address, the Wi-Fi channel or access
point changes, a source adapter loses its address, or a speed check fails.

The same lines go to `events.log`. That file is the quick answer to "did
anything happen at 9 pm"; `summary` is for working out what.

## Reading the result

`summary` prints per-column statistics, gaps in the log, a timeline, a table by
time block, which columns go bad together, and every change of default route or
Wi-Fi channel. The method is to compare columns.

| What the log shows | Where the problem is |
|---|---|
| Wired to router fine, Wi-Fi to router bad | That Wi-Fi link: radio, channel or placement. Not the router as a whole. |
| Router fine from every source, internet bad | Upstream: modem or ISP. |
| Router bad from every source | The router. |
| Every target bad from one source only | That adapter, its cable or its switch port. |
| Pings fine, DNS slow or failing | The resolver. |
| Two wireless devices go bad together | Something they share, usually the radio they are both on. |
| One device bad on its own | That device or the spot it sits in. |
| Everything bad and `default_src` changed | A VPN or adapter change on the logging machine. |

An example. Two Wi-Fi cameras kept stalling. Logged from a wired PC with the
router and both cameras as targets, the router column stayed at 1 ms all day
while each camera was slow or lost 5 to 11% of the time. When one camera was bad
the other was bad within four seconds 60 to 70% of the time, against about 20%
by chance. A shared cause, so neither camera on its own. Moving both to a wired
access point in the same room took them to 0.3% and 0.01%.

## What will mislead you

- A ping reply says the link is up, not that it can carry load. Idle cameras
  can ping cleanly and choke the moment they stream. Reproduce the problem
  while logging.
- Latency and throughput fail separately. A download can collapse while pings
  look normal, which is what `--speed-every` is for.
- The speed check is a tripwire, not a speed test. Ten megabytes is over before
  a fast line gets up to speed, so it reads low, roughly half on a gigabit
  line. Watch for it falling by a factor of ten and ignore the absolute number.
- A VPN switching on looks exactly like an outage to probes tied to a physical
  adapter. Check `default_src` before blaming the network.
- With two adapters up, ordinary traffic takes the one with the lower metric. A
  plain `ping` from a machine on both Ethernet and Wi-Fi tests Ethernet. That
  is what sources are for.
- The logging machine is part of the path. Its own cable, port and driver show
  up as a source whose every column is bad.
- A sleeping machine logs nothing. `--keep-awake` stops idle sleep but not a
  closed laptop lid.
- DHCP addresses move. Give the devices you watch a reserved address, and name
  sources by interface so the address is looked up again as it changes.
- The DNS column times a name the resolver has almost certainly cached. It
  shows whether the resolver answers promptly, not how fast upstream DNS is.
- Signal bars are not link quality. A device at full bars can still lose half
  its pings.
- "Go bad together" is correlation. A struggling device hogging airtime and a
  failing radio look the same here. Unplug one device to tell them apart.
- None of this sees inside the radio: retries, channel utilisation and
  interference from things that are not Wi-Fi need a controller that reports
  them or a monitor-mode capture.

## Running it unattended

Windows: `start "" /min python netlog.py run -c config.json`. A shortcut to
that in `shell:startup` starts it at sign-in.

Linux and macOS: `nohup python3 netlog.py run -c config.json &`, a tmux
session, or a systemd unit.

## Platforms

| | Ping, DNS, speed | Sources | Wi-Fi columns |
|---|---|---|---|
| Windows 10/11 | Run on Windows 11, Python 3.12 | By name or address | `netsh`. English-language Windows only. Run with the adapter disconnected; the connected case is tested on captured output. |
| Linux | Run on Ubuntu 24.04, Python 3.8 to 3.13 | By name or address. Names need `ip`. | `iw`. Parser tested on captured output, not run on a Wi-Fi machine. |
| macOS | Written from the man pages, not yet run | By name or address | `system_profiler`, also not yet run. macOS hides the SSID unless the terminal has Location access. |

Windows `ping` reports whole milliseconds, so anything under 1 ms is logged as 0.

## Similar tools

- [SmokePing](https://oss.oetiker.ch/smokeping/): the standard for latency
  graphs, with alerting. A service to install and configure. Use it for a
  permanent setup.
- [Uptime Kuma](https://github.com/louislam/uptime-kuma): up/down monitoring
  with notifications.
- [PingPlotter](https://www.pingplotter.com/): commercial, graphs every hop
  over time.
- [NetAlertX](https://github.com/netalertx/NetAlertX): which devices are on the
  network and when they drop off.
- [Kismet](https://www.kismetwireless.net/): the radio layer itself, with a
  monitor-mode adapter on Linux.
- A controller-based system (UniFi, Omada) shows per-client signal, rate and
  retries without any of this.

netlog covers the gap before those: one file on the machine you already have,
nothing to install, with per-adapter comparison and the Wi-Fi link state in
the same row as the pings.

## Tests

    python -m unittest discover -s tests

They use local servers and captured command output, so they need no network.
