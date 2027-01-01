//go:build windows

package main

import (
	"bytes"
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

var profileMagic = []byte("MWP1")

func protectProfile(plain []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, errors.New("empty profile")
	}
	input := windows.DataBlob{Size: uint32(len(plain)), Data: &plain[0]}
	var output windows.DataBlob
	if err := windows.CryptProtectData(&input, nil, nil, 0, nil, 1, &output); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(output.Data)))
	result := append([]byte(nil), profileMagic...)
	return append(result, unsafe.Slice(output.Data, output.Size)...), nil
}

func unprotectProfile(encoded []byte) ([]byte, error) {
	if !bytes.HasPrefix(encoded, profileMagic) {
		return encoded, nil
	}
	ciphertext := encoded[len(profileMagic):]
	if len(ciphertext) == 0 {
		return nil, errors.New("empty protected profile")
	}
	input := windows.DataBlob{Size: uint32(len(ciphertext)), Data: &ciphertext[0]}
	var output windows.DataBlob
	if err := windows.CryptUnprotectData(&input, nil, nil, 0, nil, 1, &output); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(output.Data)))
	return append([]byte(nil), unsafe.Slice(output.Data, output.Size)...), nil
}
