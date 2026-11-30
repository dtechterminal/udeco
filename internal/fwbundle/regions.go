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
