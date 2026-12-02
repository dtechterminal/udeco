# udeco_txstat: 5 GHz per-client TX retries on the Garage

The Garage AP (JioFiber JCOW414) runs its 5 GHz radio, an MT7663, with a
MediaTek driver built into Jio's kernel. The radio's firmware counts each
client's transmit attempts and failed attempts. The driver asks for them
every second, but it keeps only the successes, and no `iwpriv` command
prints any of it. Without this module, the agent reports no TX retries for
5 GHz clients (UniFi shows no value, not 0 %).

`udeco_txstat.ko` asks the firmware itself, with the driver's own
synchronous query: `MtCmdGetTxStatistic(pAd, GET_TX_STAT_ENTRY_TX_CNT, 0,
wcid, &result)`, the same call `iwpriv rai0 stat` makes. It does this for
each associated client, each time `/proc/udeco_txstat` is read. It changes
nothing in the driver: no code patched, no field written.

## Safety

- Every address and offset it uses was read from the running kernel
  (`Linux 3.18.21 #6 SMP Tue Sep 22 15:42:42 IST 2026`, firmware
  JCOW414_R2.59.1), and from MediaTek's MT7615 source (padavan-ng
  `rtpci/5.1.0.0`, which has the MT7663's code paths). See the header
  comment in `udeco_txstat.c`.
- At load, each of the four symbols it uses must lie in the kernel's own
  text, and the instructions there must match the bytes these offsets were
  read from:
  - `MtCmdGetTxStatistic`
  - `RtmpOsGetNetDevPriv`
  - `HcGetMaxStaNum`
  - the `AndesMTRxEventHandler` case that writes `TotalTxSuccessCnt`

  On any other Jio firmware it refuses to load (`-ENODEV`, with a message
  in `dmesg`).
- `deploy/jio-start.sh` (`txstat5g`) loads it once a boot, before the agent
  starts. It writes `udeco_txstat.pending` to flash before the `insmod`. If
  the unit goes down during the load, the next boot finds that mark and
  never tries again (`udeco_txstat.failed`). A refused `insmod`, or a first
  read without the expected header, also writes `udeco_txstat.failed`
  (after an `rmmod`). `force-observe` skips it.
- Each read sleeps on the firmware's answer, about one round trip per
  client, the same as `iwpriv rai0 stat`. The agent reads the file once per
  5 GHz reading (at most every 5 s).

## Install

CI builds it with the other Garage modules
(`tools/econet-kernel/build-modules.sh`, Docker). Releases carry it as
`udeco_txstat-jio-jcow414.ko.gz`.

```sh
deploy/jio-ap.sh --txstat-module udeco_txstat-jio-jcow414.ko.gz
```

This installs `/flash2/udeco/udeco_txstat.ko.gz` and clears any earlier
`.failed` or `.pending` mark. The module is loaded at the next reboot, or
now with:

```sh
/flash2/udeco/start.sh txstat5g
```

To remove it: `rmmod udeco_txstat; rm /flash2/udeco/udeco_txstat.ko.gz`.

## Output

```
udeco_txstat 1 dev=rai0 stations=1 queries=40 failed=0
fc:3c:d7:31:00:cd 1 1 12 1 480 31 40 91022
```

The header gives the radio, the clients read now, and the queries and
failed queries since the load. A header of `dev=rai0 down` or `absent`
means the radio is down or missing.

Each client line has these fields:

| Field | Meaning |
|---|---|
| MAC | the client |
| AID | its association ID |
| wcid | its slot in the driver's table |
| `last_cnt`, `last_fail` | the firmware's last answer |
| `sum_cnt`, `sum_fail` | this module's sums of the answers since the association |
| `reads` | the answers summed |
| `drv_succ` | the driver's own `TotalTxSuccessCnt` (u32) |

## How the agent counts

The firmware clears a client's counts as each query reads them. The
driver's sum of successes is only right if it does. So each read of this
module gets what the client sent since the driver's last once-a-second
query: a sample. The samples fall at random points of that second, so
their failure rate stands for the whole. The agent
(`internal/mtkwifi/txstat.go`) counts:

- packets = `drv_succ` + (`sum_cnt` − `sum_fail`)
- retries = `sum_fail` + `drv_succ` × `sum_fail` / (`sum_cnt` − `sum_fail`)

Both counts only grow. When a client re-associates, the module's sums and
the driver's count drop, and the agent starts counting again.

## Still to check on the unit

Run these with a client on 5 GHz and traffic to it:

1. Clear on read: `cat /proc/udeco_txstat` twice, a few seconds apart. If
   `last_cnt` stays small (under one second of the client's packets) and
   does not grow with time, the counts are cleared on read, as assumed. If
   it grows between reads, they run from the association. In that case
   the agent should use `last_cnt`/`last_fail` directly, not the scaling.
2. `drv_succ` should grow by roughly the client's packets per second
   (compare `ifconfig rai0` TX packets over the same time).
3. Compare UniFi's TX retries % for the client with the ratio
   `sum_fail / sum_cnt`.
