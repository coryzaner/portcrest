//go:build windows

package client

import (
	"bytes"
	"unsafe"

	"golang.org/x/sys/windows"
)

var deviceSecretPrefix = []byte("PCDK1")

func sealDeviceSecret(plain []byte) ([]byte, error) {
	in := deviceBlob(plain)
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN|windows.CRYPTPROTECT_LOCAL_MACHINE, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append(append([]byte{}, deviceSecretPrefix...), deviceCopyBlob(out)...), nil
}

func openDeviceSecret(raw []byte) ([]byte, error) {
	if !bytes.HasPrefix(raw, deviceSecretPrefix) {
		return raw, nil
	}
	in := deviceBlob(raw[len(deviceSecretPrefix):])
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return deviceCopyBlob(out), nil
}

func protectDevicePath(path string) error {
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

func deviceBlob(raw []byte) windows.DataBlob {
	if len(raw) == 0 {
		return windows.DataBlob{}
	}
	return windows.DataBlob{Size: uint32(len(raw)), Data: &raw[0]}
}

func deviceCopyBlob(raw windows.DataBlob) []byte {
	if raw.Data == nil || raw.Size == 0 {
		return nil
	}
	return append([]byte(nil), unsafe.Slice(raw.Data, raw.Size)...)
}
