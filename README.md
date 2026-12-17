# netlog

Logs network latency to CSV from one machine: to several targets at once and,
if you want, out of several adapters at once. It prints a line when something
goes bad and another when it clears, and afterwards it reads the logs back and
shows which part of the path went bad, and when.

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

Run `check` before a long run. It prints one round and any warning about the
setup, so a mistyped adapter name shows up now and not tomorrow.

## Choosing what to watch

Settings come from flags, from a JSON file (`-c config.json`, see
`config.example.json`), or both. Flags replace single values and add to the
lists.

    python netlog.py run \
        -t router=192.168.1.1 -t internet=1.1.1.1 -t camera=192.168.1.50 \
        -s eth=Ethernet -s wifi=Wi-Fi \
        --dns router=192.168.1.1

Three things to get right:

- Keep the router and an internet host in the list. The two defaults are only
  added when you name no targets at all, and they are the controls everything
  else is compared against.
- Give targets as addresses, not names. A name is looked up again for every
  ping, so a DNS problem would show up as that device not answering.
- Name sources by interface: `Ethernet` and `Wi-Fi` on Windows, `eth0`,
  `wlan0` or `en0` elsewhere. Windows also takes the adapter's IPv4 address.
  Linux and macOS do not, because there an address does not choose the
  adapter.

| Flag | Config key | Default | Meaning |
|---|---|---|---|
| `-t NAME=HOST` | `targets` | gateway, 1.1.1.1 | Hosts to ping. Pick one per segment you want to tell apart. |
| `-s NAME=ADAPTER` | `sources` | none | Send every ping out of this adapter as well. |
| `--dns NAME=SERVER` | `dns` | gateway, when no targets are given | Resolver to time an A-record lookup against. |
| `--dns-query NAME` | `dns_query` | example.com | The name looked up. |
| `-i SECONDS` | `interval` | 2 | Time between rounds. |
| `--timeout SECONDS` | `timeout` | 1 | How long to wait for a reply. |
| `--slow-ms MS` | `slow_ms` | 100 | A reply slower than this counts as slow in the live events. |
| `-o FOLDER` | `out_dir` | logs | Where the CSV files go. |
| `--no-wifi` | `wifi` | on | Skip the Wi-Fi link columns. |
| `--speed-every SECONDS` | `speed.every` | off | Small download and upload per source. Uses data: 14 MB per source per run, about 2 GB a day per source at 600. |
| `--keep-awake` | `keep_awake` | off | Ask the OS not to idle-sleep (Windows, macOS). |
| `--duration SECONDS` | | until stopped | Stop on its own. |
| `-v` | | | Print every round. |

`speed` in the config file also takes `down_url`, `up_url`, `up_bytes`,
`max_seconds`, and `min_down_mbps` / `min_up_mbps` to get an event line when a
check comes in under that. The example config leaves speed checks off; set
`"speed": {"every": 600}` to turn them on.

`summary` takes files, folders or globs, plus `--last 2h`, `--since` and
`--until` (`HH:MM` or `YYYY-MM-DD HH:MM`), `--only TEXT` to pick columns,
`--slow-ms` (default 100), `--bucket MINUTES` and `--window SECONDS`.

## What gets written

`ping_<start>.csv`, one row per round:

- `timestamp`: local time.
- `<target>_ms`, or `<source>_<target>_ms` when sources are set: round trip in
  milliseconds.
- `dns_<name>_ms`: lookup time.
- `default_src`: the local address the default route is using.
- `speed_active`: 1 while a speed check was running.
- `wifi_state`, `wifi_ssid`, `wifi_bssid`, `wifi_band`, `wifi_channel`,
  `wifi_rssi`, `wifi_rx_mbps`, `wifi_tx_mbps`: the Wi-Fi link of this machine.

A latency cell that is not a number holds one of four words. The first two say
something about the target. The last two mean the probe never left this
machine, so they stay out of the loss figures and are listed on their own.

| Cell | Meaning | In `summary` |
|---|---|---|
| `TIMEOUT` | Sent, and no reply came in time. | Lost. |
| `FAIL` | DNS only. The resolver answered, with an error or with no address. | Lost, and listed as an error reply. |
| `NOIP` | The source adapter had no address, so nothing was sent. | Not counted. Listed as not probed. |
| `ERR` | The probe could not run: a name that did not resolve, no route, a missing adapter. | Not counted. Listed as not probed. |

`speed_<start>.csv`: `<source>_down_mbps` and `<source>_up_mbps`, or `FAIL`
for a check that did not complete.

`events.log`: the event lines described below, appended across runs.

A new CSV starts at each launch and at midnight. Every row is flushed, so the
files can be read while logging continues. `summary` also reads latency CSVs
from other tools as long as there is a `timestamp` column.

## While it runs

    2026-03-02 21:14:06  event detected - slow, wifi_router_ms: 412 ms
    2026-03-02 21:14:52  cleared - slow, wifi_router_ms (lasted about 38s, worst 1280 ms)
    2026-03-02 21:20:10  event detected - no reply, camera_ms
    2026-03-02 21:25:30  event detected - error reply, dns_router_ms
    2026-03-02 21:31:44  default route source changed: 192.168.1.20 -> 10.2.0.2 (a VPN or adapter switching)
    2026-03-02 21:40:02  event detected - probe could not run, wifi_camera_ms

Two bad readings in a row start an event and five good ones clear it, so a
single slow ping is not reported. The duration runs from the first bad reading
to the last one. "Unsteady" covers the scattered kind: 6 of the last 30
readings slow or lost without two in a row.

The words say what kind of trouble it was. "No reply" is a ping that was sent
and not answered. "Error reply" is a resolver that answered with an error.
"Probe could not run" and "no address on source" are faults on the logging
machine, not on the target.

A line is also written when the default route moves to another address, the
Wi-Fi channel or access point changes, or a speed check fails.

The same lines go to `events.log`. That file is the quick answer to "did
anything happen at 9 pm"; `summary` is for working out what.

## Reading the result

`summary` prints per-column statistics, rounds that were not probed, gaps in
the log, bad readings that fell inside a speed check, a timeline, a table by
time block, which columns go bad together, and every change of default route
or Wi-Fi channel. The method is to compare columns.

The table says where to look next. It is not a verdict.

| What the log shows | Look at next |
|---|---|
| Wired to router fine, Wi-Fi to router bad | That Wi-Fi link: signal, channel or placement. Not the router as a whole. |
| Router fine from every source, internet bad | Your own traffic first. A backup, an upload or a big download fills the line and does exactly this. If the line was idle, the modem or the ISP. |
| Router bad, internet through it fine at the same moments | Usually nothing. A busy router is slow to answer pings sent to itself and still forwards normally. Believe the internet column. |
| Router and internet bad from every source | The router, or whatever sits between it and the logging machine. |
| Every target bad from one source only | That adapter, its cable or its switch port. |
| Pings fine, DNS slow or failing | The resolver. |
| Two wireless devices go bad together | Something they share, usually the radio they are both on. |
| One device bad on its own | That device or the spot it sits in. If it runs on battery, see the next section. |
| Everything bad and `default_src` changed | A VPN or adapter change on the logging machine. |
| Rounds listed as not probed | That adapter on the logging machine: it lost its link or its address, or the probe could not start. For Wi-Fi, compare with the connection-state changes at the same times. |

An example. Two Wi-Fi cameras kept stalling. Logged from a wired PC with the
router and both cameras as targets, the router column stayed at 1 ms all day
while each camera was slow or lost 5 to 11% of the time. When one camera was bad
the other was bad within four seconds 60 to 70% of the time, against about 20%
at a moment picked at random. A shared cause, so neither camera on its own.
Moving both to a wired access point in the same room took them to 0.3% and
0.01%.

That comparison is one line of the summary:

    when cam1_ms is bad, cam2_ms is too 64% of the time (21% at any moment; 38 of 52 separate occasions)

Three figures. How often the second column was also bad when the first was.
How often that is true of any reading at all, which is what the first figure
has to beat. And how many separate times the first column went bad, with how
many of those the second shared. The first two count readings, so one long
outage can fill them on its own. The last counts occasions, and under three
the line says it could be coincidence. Take it at its word until it repeats.

## What will mislead you

- A ping reply says the link is up, not that it can carry load. Idle cameras
  can ping cleanly and choke the moment they stream. Reproduce the problem
  while logging.
- Latency and throughput fail separately. A download can collapse while pings
  look normal, which is what `--speed-every` is for.
- The speed check is a tripwire, not a speed test. Ten megabytes is over before
  a fast line gets up to speed, so it reads low, roughly half on a gigabit
  line. Watch for it falling by a factor of ten and ignore the absolute number.
- The speed check loads the line it is measuring. Slow pings during a check
  may be the check. The summary counts how many bad readings fell inside one.
- One threshold covers every column. 100 ms suits an internet host. A wired
  device that goes from 1 ms to 40 ms is in trouble and never crosses it. For
  anything on your own network read the median and p95 columns, or run
  `summary --slow-ms 20`.
- Devices that sleep answer late. Phones, tablets, battery cameras and a lot
  of smart-home gear switch their radio off between beacons to save power, and
  reply to pings slowly or not at all while idle. That is the device, not the
  network. Prefer targets that are plugged in and busy.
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
- IPv4 only. Browsers use IPv6 where it is available, so a fault on that path
  can be felt and never logged.
- Signal bars are not link quality. A device at full bars can still lose half
  its pings.
- "Go bad together" is correlation. A struggling device hogging airtime and a
  failing radio look the same here. Unplug one device to tell them apart.
- None of this sees inside the radio: retries, channel utilisation and
  interference from things that are not Wi-Fi need a controller that reports
  them or a monitor-mode capture.

Each operating system adds a trap of its own. See Platforms.

## Running it unattended

Windows: `start "" /min python netlog.py run -c config.json`. A shortcut to
that in `shell:startup` starts it at sign-in. In the classic console window,
clicking inside it selects text and holds the program still until you press
Esc or Enter. If the summary shows a logging gap you cannot explain, suspect
that.

Linux and macOS: `nohup python3 netlog.py run -c config.json &`, a tmux
session, or a systemd unit.

If the logger stops on an error, the reason is the last line of `events.log`,
provided the disk could still be written.

`summary` loads every file it is given before it applies `--last`. After weeks
of logging, give it the recent files and not the whole folder. A 30-day folder
took 10 seconds and 1.5 GB of memory in testing; the newest file alone took
under a second.

    python netlog.py summary "logs/ping_20260302_*.csv" --last 30m

## Platforms

| | Ping, DNS, speed | Sources | Wi-Fi columns |
|---|---|---|---|
| Windows 10/11 | Run on Windows 11, Python 3.12 | By name or address | `netsh`. English-language Windows only. Run with the adapter disconnected; the connected case is tested on captured output. |
| Linux | Run on Ubuntu 24.04, Python 3.8 to 3.13 | By name only. Needs `ip`. Two adapters at once run on virtual links, not on real hardware. | `iw`. Parser tested on captured output, not run on a Wi-Fi machine. |
| macOS | Written from the man pages, not yet run | By name only | `system_profiler`, also not yet run. macOS hides the SSID unless the terminal has Location access. |

Windows:

- `ping` reports whole milliseconds, so anything under 1 ms is logged as 0.
- From Windows 11 24H2, `netsh` gives no Wi-Fi details until Location services
  are on (Settings > Privacy & security > Location, including the switch for
  desktop apps). Until then the Wi-Fi columns are blank. `check` and `run`
  print a note when they see this. The note is written from Microsoft's
  documentation and has not been tried on such a machine.
- Telling `ERR` from `TIMEOUT` reads the English text of `ping`. In another
  display language a ping that could not be sent is logged as `TIMEOUT`.

Linux:

- With two adapters on the same network, Linux by default answers ARP for
  either address on both. Other devices then send some replies to the wrong
  adapter, and one source shows loss that did not happen. In testing this
  roughly doubled the loss shown for a device after a real outage. `check` and
  `run` print a reminder. The fix:

      sudo sysctl -w net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_announce=2

  Put the two settings in a file under `/etc/sysctl.d/` to keep them across
  reboots.

macOS: nothing here has been run on a Mac. Treat the first run as the test.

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

## Changes in 0.2

- `NOIP` and `ERR` no longer count as loss. They are listed as not probed.
- A ping that could not be sent (unknown name, no route, missing adapter) is
  logged as `ERR`, not `TIMEOUT`.
- "Go bad together" works on seconds, not rows, so it no longer pairs readings
  across a logging gap. It leaves out stretches where one of the two columns
  was not being logged, and it says how many separate occasions it rests on.
- The summary points out bad readings that fell inside a speed check.
- `--last` covers the same stretch of time for the latency and speed logs.
- An event's duration and worst value include the reading that began it.
- Live events say "error reply" and "probe could not run" where they used to
  say "no reply".
- Linux and macOS refuse a source given as an address.
- The example config no longer turns speed checks on.
- A crash is recorded in `events.log`.
