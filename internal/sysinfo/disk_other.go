//go:build !linux

package sysinfo

func diskUsage(string) (total, used uint64) { return 0, 0 }
