//go:build !windows

package main

func protectProfile(plain []byte) ([]byte, error)     { return plain, nil }
func unprotectProfile(encoded []byte) ([]byte, error) { return encoded, nil }
