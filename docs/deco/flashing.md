# Flashing udeco firmware onto a Deco X20 V2

This guide puts the udeco firmware image (`udeco-fw-deco-x20-<version>.bin`
from a release) on a Deco X20 for the first time. After it, the unit is a
UniFi access point: the UniFi Network controller adopts it and configures it,
and TP-Link's app no longer manages it.

## Read this first

- **Deco X20 V2 only.** The image is built from TP-Link's firmware for the
  X20 **V2** hardware (1.3.0 Build 20250912) and has only ever run on X20 V2
  units. Check the hardware version on the label under the unit. Do not flash
  an X20 of another hardware version, or any other Deco model. TP-Link's
  firmware file also names the X25 and W3600, but udeco has never run on
  them: don't flash those either.
- **You need a UniFi Network controller.** udeco firmware has no web page, no
  TP-Link app support and no Wi-Fi of its own: until a UniFi controller
  adopts it, the unit broadcasts nothing. Tested with UniFi Network 11.1.50
  on a UniFi Cloud Gateway. The controller must be reachable on the unit's
  LAN (see [Adopt](#4-adopt-it-in-unifi)).
- **Every unit needs an Ethernet uplink.** TP-Link's wireless mesh is not in
  the image, so a unit that reached the network over the mesh will be cut
  off.
- **At your own risk.** Flashing third-party firmware can leave a unit that
  needs a serial console to recover, and it voids TP-Link's support. udeco
  is not affiliated with TP-Link or Ubiquiti.
- **TP-Link's code.** The image contains TP-Link's proprietary kernel,
  drivers and most of its root filesystem, rebuilt with udeco's agent.

## What you need

- A computer with an Ethernet port and a cable.
- From the release: `udeco-fw-deco-x20-<version>.bin` and `SHA256SUMS`.

No root shell or TP-Link account is needed: the Deco's bootloader has a
recovery mode that takes the image over Ethernet.

## 1. Check the download

In the folder with both files:

```sh
sha256sum -c --ignore-missing SHA256SUMS   # must print: udeco-fw-deco-x20-<version>.bin: OK
```

Never flash a file that does not pass this check.

## 2. Connect the computer straight to the Deco

1. Unplug the Deco's power and every cable from it.
2. Connect the computer to one of the Deco's Ethernet ports, with nothing
   else on that cable. In recovery mode the Deco takes the address
   192.168.0.1, which may be your router's own address, so keep it off your
   network until it is done.
3. Give the computer's wired connection a fixed address: `192.168.0.2`,
   netmask `255.255.255.0`, no gateway.

## 3. Start recovery mode and upload

1. Press and hold the reset button, and plug the power in while holding it.
2. Keep holding until the LED **blinks green**, then let go. The Deco is in
   recovery mode.
3. On the computer, open **http://192.168.0.1** in a browser. The recovery
   page loads.
4. Choose `udeco-fw-deco-x20-<version>.bin` and upload it.
5. Wait. The Deco writes the image and reboots by itself. **Don't unplug its
   power** until it has rebooted.

If the page refuses the file, check the download again (step 1) and make
sure it is the X20 V2 image.

When it has rebooted, unplug the computer, set its connection back to
automatic, and connect the Deco's Ethernet to your network. Its Wi-Fi stays
off until a controller adopts it; it asks for a DHCP lease and looks for a
controller within about 2 minutes of booting.

## 4. Adopt it in UniFi

The unit appears in the controller's device list waiting for adoption, as a
**U6 Lite** with the Deco's MAC address. Click **Adopt**. A minute or two
later it is online and the controller's Wi-Fi networks come up on it.

The unit finds the controller the way a UniFi access point does: DHCP option
43, the DNS name `unifi`, or the controller's Layer 2 discovery when both
are on the same LAN. If it never shows up, give it one of the first two, or
put it on the controller's LAN.

## 5. Add your SSH key (recommended)

The image holds no one's SSH keys. Two ways in exist:

- **Device SSH:** turn on Device SSH Authentication in the controller's
  site settings; then `ssh <username>@<deco-ip>` (port 22) with those
  credentials gives a root shell on an adopted unit.
- **Rescue SSH** (port 2022, keys only): the way in when the controller is
  unreachable. It opens after 10 minutes without the controller, or for 30
  minutes after a short press of the reset button. It admits the public keys
  in `/tp_data/udeco/rescue_authorized_keys` (one per line), which survive
  a factory reset. Add yours while Device SSH works:

  ```sh
  echo 'ssh-ed25519 AAAA... you@laptop' >>/tp_data/udeco/rescue_authorized_keys
  ```

A unit that ran udeco's agent on TP-Link's firmware before keeps its
`/tp_data/udeco` config and rescue keys.

## Afterwards

- **Factory reset:** hold the reset button for 5 seconds. The unit forgets
  its controller and adoption, stays on udeco firmware, and waits to be
  adopted again. Forgetting it in the controller does the same.
- **Updates:** a unit on udeco firmware never flashes itself. When a newer
  signed release exists, the controller's event log says
  `update <version> available`. Flash it the same way, through recovery
  mode. Your settings in `/tp_data/udeco` and your rescue keys are kept. From
  a Device SSH shell you can also copy the image to `/tmp`, check it with
  `md5sum` against the release's, and run
  `bcm_flasher /tmp/udeco-fw-deco-x20-<version>.bin 26607636 6164`, then
  `reboot` (use exactly those two numbers, and reboot only after it prints
  `Image flash complete`).
- **Back to TP-Link's firmware:** upload TP-Link's official image for the
  X20 V2 (the `.bin` inside the zip from TP-Link's download page) through
  recovery mode the same way.
