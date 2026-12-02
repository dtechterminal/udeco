// SPDX-License-Identifier: GPL-2.0-or-later

package fwbundle

// Regions is where a device's firmware image keeps its bootfs and rootfs:
// each region's offset in the image and its size. The on-unit writer
// (internal/fwupdate) copies them to the inactive slot's partitions.
func Regions(dev string) (bootfsOff, bootfsSize, rootfsOff, rootfsSize int64, err error) {
	d, err := lookup(dev)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	l := d.layout
	return l.bootfsStart, l.bootfsSize(), l.rootfsStart, l.rootfsSize(), nil
}

// flasherTail is what bcm_flasher's size takes past the WFI CRC: the
// first 16 bytes of the WFI metadata (with them, the size and offset the
// owner's units have been flashed with by hand since 2026-12-01).
const flasherTail = 16

// FlasherArgs are bcm_flasher's [file sizes] and [up file offset] for an
// image of device dev: the bytes from the bootfs on, through the WFI CRC
// and the start of its metadata, and where they start. For the Deco X20:
// 26607636 and 6164 (0x1960014, 0x1814).
func FlasherArgs(dev string) (size, offset int64, err error) {
	d, err := lookup(dev)
	if err != nil {
		return 0, 0, err
	}
	l := d.layout
	return l.crcOff + 4 + flasherTail - l.bootfsStart, l.bootfsStart, nil
}
