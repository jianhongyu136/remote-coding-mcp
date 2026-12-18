//go:build ignore

// icon_gen.go reads internal/gui/assets/app-icon.png and generates Windows COFF
// resource objects (rsrc_windows_amd64.syso and rsrc_windows_arm64.syso) that
// embed a multi-size application icon (RT_ICON + RT_GROUP_ICON) directly into
// remote-coding-mcp-gui.exe without requiring external tooling.
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/png"
	"os"
	"path/filepath"

	xdraw "golang.org/x/image/draw"
)

const (
	rtIcon      = 3
	rtGroupIcon = 14
	langEnUS    = 0x0409

	coffMachineAMD64 = 0x8664
	coffMachineARM64 = 0xAA64

	relocAMD64Addr32NB = 0x0003
	relocARM64Addr32NB = 0x0002

	scnCntInitializedData = 0x00000040
	scnMemRead            = 0x40000000
	symClassStatic        = 3
)

type iconEntry struct {
	size int
	data []byte
}

func main() {
	srcPath := filepath.Join("..", "..", "internal", "gui", "assets", "app-icon.png")
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		fatalf("read source icon %s: %v", srcPath, err)
	}
	srcImg, err := png.Decode(bytes.NewReader(raw))
	if err != nil {
		fatalf("decode source PNG: %v", err)
	}

	sizes := []int{16, 24, 32, 48, 64, 128, 256}
	entries := make([]iconEntry, 0, len(sizes))
	for _, sz := range sizes {
		var payload []byte
		if sz == 256 {
			payload, err = encodePNGIcon(srcImg, sz)
		} else {
			payload, err = encodeDIBIcon(srcImg, sz)
		}
		if err != nil {
			fatalf("encode %dx%d icon: %v", sz, sz, err)
		}
		entries = append(entries, iconEntry{size: sz, data: payload})
	}

	groupData := buildGroupIconDir(entries)

	targets := []struct {
		filename  string
		machine   uint16
		relocType uint16
	}{
		{"rsrc_windows_amd64.syso", coffMachineAMD64, relocAMD64Addr32NB},
		{"rsrc_windows_arm64.syso", coffMachineARM64, relocARM64Addr32NB},
	}

	for _, t := range targets {
		syso := buildIconSYSO(entries, groupData, t.machine, t.relocType)
		if err := os.WriteFile(t.filename, syso, 0o644); err != nil {
			fatalf("write %s: %v", t.filename, err)
		}
		fmt.Printf("generated %s (%d bytes, %d icon sizes)\n", t.filename, len(syso), len(entries))
	}
}

func scaleNRGBA(src image.Image, size int) *image.NRGBA {
	dst := image.NewNRGBA(image.Rect(0, 0, size, size))
	xdraw.CatmullRom.Scale(dst, dst.Bounds(), src, src.Bounds(), xdraw.Over, nil)
	return dst
}

func encodePNGIcon(src image.Image, size int) ([]byte, error) {
	dst := scaleNRGBA(src, size)
	var buf bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestCompression}
	if err := enc.Encode(&buf, dst); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// encodeDIBIcon encodes a 32-bit BGRA BITMAPINFOHEADER + XOR pixels + 1bpp AND mask
// for maximum compatibility across Windows Explorer, taskbar, and Win32 icon APIs.
func encodeDIBIcon(src image.Image, size int) ([]byte, error) {
	img := scaleNRGBA(src, size)
	andRowBytes := ((size + 31) / 32) * 4
	xorBytes := size * size * 4
	andBytes := size * andRowBytes

	buf := make([]byte, 40+xorBytes+andBytes)
	// BITMAPINFOHEADER (40 bytes)
	binary.LittleEndian.PutUint32(buf[0:4], 40)             // biSize
	binary.LittleEndian.PutUint32(buf[4:8], uint32(size))   // biWidth
	binary.LittleEndian.PutUint32(buf[8:12], uint32(size*2)) // biHeight (XOR + AND)
	binary.LittleEndian.PutUint16(buf[12:14], 1)            // biPlanes
	binary.LittleEndian.PutUint16(buf[14:16], 32)           // biBitCount
	binary.LittleEndian.PutUint32(buf[16:20], 0)            // biCompression (BI_RGB)
	binary.LittleEndian.PutUint32(buf[20:24], uint32(xorBytes+andBytes))

	// XOR bitmap (bottom-up BGRA) and AND mask (bottom-up 1bpp)
	xorOff := 40
	andOff := 40 + xorBytes
	for y := 0; y < size; y++ {
		srcY := size - 1 - y
		rowAndStart := andOff + y*andRowBytes
		for x := 0; x < size; x++ {
			c := img.NRGBAAt(x, srcY)
			p := xorOff + (y*size+x)*4
			buf[p+0] = c.B
			buf[p+1] = c.G
			buf[p+2] = c.R
			buf[p+3] = c.A
			if c.A == 0 {
				buf[rowAndStart+x/8] |= 1 << (7 - uint(x%8))
			}
		}
	}
	return buf, nil
}

func buildGroupIconDir(entries []iconEntry) []byte {
	var buf bytes.Buffer
	// GRPICONDIR header (6 bytes)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))            // idReserved
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))            // idType (RT_ICON)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(entries))) // idCount

	// GRPICONDIRENTRY (14 bytes each)
	for i, e := range entries {
		dim := uint8(e.size)
		if e.size >= 256 {
			dim = 0
		}
		buf.WriteByte(dim)                                              // bWidth
		buf.WriteByte(dim)                                              // bHeight
		buf.WriteByte(0)                                                // bColorCount
		buf.WriteByte(0)                                                // bReserved
		_ = binary.Write(&buf, binary.LittleEndian, uint16(1))          // wPlanes
		_ = binary.Write(&buf, binary.LittleEndian, uint16(32))         // wBitCount
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(e.data))) // dwBytesInRes
		_ = binary.Write(&buf, binary.LittleEndian, uint16(i+1))        // nID (1..N)
	}
	return buf.Bytes()
}

func align4(n uint32) uint32 {
	return (n + 3) &^ 3
}

func buildIconSYSO(entries []iconEntry, groupData []byte, machine, relocType uint16) []byte {
	n := len(entries)

	// Compute .rsrc tree layout offsets:
	// [0] Root directory: 16 + 2*8 = 32 bytes (types: RT_ICON=3, RT_GROUP_ICON=14)
	offRoot := uint32(0)
	offIconIDDir := offRoot + 16 + 2*8
	// [1] RT_ICON ID directory: 16 + n*8
	offGroupIDDir := offIconIDDir + 16 + uint32(n)*8
	// [2] RT_GROUP_ICON ID directory: 16 + 1*8 = 24
	offLangDirs := offGroupIDDir + 16 + 8
	// [3] Language directories: (n + 1) directories, each 16 + 8 = 24 bytes
	offDataEntries := offLangDirs + uint32(n+1)*24
	// [4] IMAGE_RESOURCE_DATA_ENTRY structs: (n + 1) * 16 bytes
	offPayloads := offDataEntries + uint32(n+1)*16

	// Compute payload offsets (each 4-byte aligned)
	payloadOffsets := make([]uint32, n+1)
	cur := offPayloads
	for i, e := range entries {
		payloadOffsets[i] = cur
		cur = align4(cur + uint32(len(e.data)))
	}
	payloadOffsets[n] = cur
	rsrcSize := align4(cur + uint32(len(groupData)))

	rsrc := make([]byte, rsrcSize)
	putDir := func(off uint32, idEntries uint16) {
		binary.LittleEndian.PutUint16(rsrc[off+14:off+16], idEntries)
	}
	putDirEntry := func(off uint32, name, offsetToData uint32) {
		binary.LittleEndian.PutUint32(rsrc[off:off+4], name)
		binary.LittleEndian.PutUint32(rsrc[off+4:off+8], offsetToData)
	}
	putDataEntry := func(off, dataRVA, size uint32) {
		binary.LittleEndian.PutUint32(rsrc[off:off+4], dataRVA)
		binary.LittleEndian.PutUint32(rsrc[off+4:off+8], size)
	}

	const subdirBit = uint32(0x80000000)

	// Root directory
	putDir(offRoot, 2)
	putDirEntry(offRoot+16, rtIcon, subdirBit|offIconIDDir)
	putDirEntry(offRoot+24, rtGroupIcon, subdirBit|offGroupIDDir)

	// RT_ICON ID directory (IDs 1..n)
	putDir(offIconIDDir, uint16(n))
	for i := 0; i < n; i++ {
		langOff := offLangDirs + uint32(i)*24
		putDirEntry(offIconIDDir+16+uint32(i)*8, uint32(i+1), subdirBit|langOff)
	}

	// RT_GROUP_ICON ID directory (ID 1)
	putDir(offGroupIDDir, 1)
	groupLangOff := offLangDirs + uint32(n)*24
	putDirEntry(offGroupIDDir+16, 1, subdirBit|groupLangOff)

	// Language directories + data entries + relocations
	relocOffsets := make([]uint32, 0, n+1)
	for i := 0; i < n; i++ {
		langOff := offLangDirs + uint32(i)*24
		dataEntryOff := offDataEntries + uint32(i)*16
		putDir(langOff, 1)
		putDirEntry(langOff+16, langEnUS, dataEntryOff)
		putDataEntry(dataEntryOff, payloadOffsets[i], uint32(len(entries[i].data)))
		relocOffsets = append(relocOffsets, dataEntryOff)
		copy(rsrc[payloadOffsets[i]:], entries[i].data)
	}
	groupDataEntryOff := offDataEntries + uint32(n)*16
	putDir(groupLangOff, 1)
	putDirEntry(groupLangOff+16, langEnUS, groupDataEntryOff)
	putDataEntry(groupDataEntryOff, payloadOffsets[n], uint32(len(groupData)))
	relocOffsets = append(relocOffsets, groupDataEntryOff)
	copy(rsrc[payloadOffsets[n]:], groupData)

	// Assemble COFF object file
	const (
		fileHeaderSize    = 20
		sectionHeaderSize = 40
		relocSize         = 10
		symbolSize        = 18
	)
	rawDataPtr := uint32(fileHeaderSize + sectionHeaderSize)
	relocPtr := rawDataPtr + rsrcSize
	symTablePtr := relocPtr + uint32(len(relocOffsets)*relocSize)

	var out bytes.Buffer
	// IMAGE_FILE_HEADER (20 bytes)
	_ = binary.Write(&out, binary.LittleEndian, machine)
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))   // NumberOfSections
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))   // TimeDateStamp
	_ = binary.Write(&out, binary.LittleEndian, symTablePtr) // PointerToSymbolTable
	_ = binary.Write(&out, binary.LittleEndian, uint32(1))   // NumberOfSymbols
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))   // SizeOfOptionalHeader
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))   // Characteristics

	// IMAGE_SECTION_HEADER (40 bytes)
	var secName [8]byte
	copy(secName[:], ".rsrc")
	out.Write(secName[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))                    // VirtualSize
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))                    // VirtualAddress
	_ = binary.Write(&out, binary.LittleEndian, rsrcSize)                     // SizeOfRawData
	_ = binary.Write(&out, binary.LittleEndian, rawDataPtr)                   // PointerToRawData
	_ = binary.Write(&out, binary.LittleEndian, relocPtr)                     // PointerToRelocations
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))                    // PointerToLinenumbers
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(relocOffsets)))    // NumberOfRelocations
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))                    // NumberOfLinenumbers
	_ = binary.Write(&out, binary.LittleEndian, uint32(scnCntInitializedData|scnMemRead))

	// Section raw data
	out.Write(rsrc)

	// COFF Relocations (10 bytes each)
	for _, roff := range relocOffsets {
		_ = binary.Write(&out, binary.LittleEndian, roff)      // VirtualAddress
		_ = binary.Write(&out, binary.LittleEndian, uint32(0)) // SymbolTableIndex (.rsrc)
		_ = binary.Write(&out, binary.LittleEndian, relocType) // Type (ADDR32NB)
	}

	// COFF Symbol Table (18 bytes: ".rsrc" section symbol)
	out.Write(secName[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(0)) // Value
	_ = binary.Write(&out, binary.LittleEndian, int16(1))  // SectionNumber (1-based)
	_ = binary.Write(&out, binary.LittleEndian, uint16(0)) // Type
	out.WriteByte(symClassStatic)                          // StorageClass
	out.WriteByte(0)                                       // NumberOfAuxSymbols

	// COFF String Table (4 bytes, empty)
	_ = binary.Write(&out, binary.LittleEndian, uint32(4))

	return out.Bytes()
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "icon_gen: "+format+"\n", args...)
	os.Exit(1)
}
