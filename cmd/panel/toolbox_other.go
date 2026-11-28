//go:build !linux

package main

import "errors"

func localToolbox(data, action string) error {
	return errors.New("请在安装面板的 Linux 主机以 root 运行 yz")
}
