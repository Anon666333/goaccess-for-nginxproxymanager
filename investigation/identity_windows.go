package main

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

const logOpenFlags = os.O_RDONLY

func fileID(file *os.File, _ os.FileInfo) (string, error) {
	var info windows.ByHandleFileInformation
	err := windows.GetFileInformationByHandle(windows.Handle(file.Fd()), &info)
	return fmt.Sprintf("%d:%d:%d", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow), err
}
