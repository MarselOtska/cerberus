// Package imagetext extracts the text an image carries outside its pixels:
// PNG text chunks and EXIF, and JPEG EXIF, XMP and comments. An agent that
// reads an image file can read this text; a reviewer looking at the picture
// does not see it. The package parses only the bytes it is given and does no
// I/O.
//
// Every length and offset in the file is checked against the input before it
// is used, and each limit below caps the work a hostile file can cause.
package imagetext

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"unicode/utf16"

	"github.com/MarselOtska/cerberus/internal/review"
)

const (
	// maxInput bounds the image Extract accepts.
	maxInput = 20 << 20
	// maxValue bounds one value, and so how far one compressed chunk may
	// expand: a 1 KiB zlib stream can inflate to megabytes.
	maxValue = 64 << 10
	// maxTotal bounds all keys and values of one image together.
	maxTotal = 256 << 10
	// maxIFDEntries bounds the TIFF directory entries read, over both IFDs.
	maxIFDEntries = 512
	// maxSegments bounds the PNG chunks or JPEG markers walked.
	maxSegments = 4096
)

// Entry kinds.
const (
	kindPNGText    = "png-text"
	kindPNGZText   = "png-ztxt"
	kindPNGIText   = "png-itxt"
	kindPNGExif    = "png-exif"
	kindJPEGExif   = "jpeg-exif"
	kindJPEGXMP    = "jpeg-xmp"
	kindJPEGXMPExt = "jpeg-xmp-ext"
	kindJPEGCom    = "jpeg-com"
)

// MaxValue is the longest Value an Entry holds; a longer one is cut there.
const MaxValue = maxValue

// ErrTooLarge is returned for a PNG or JPEG over 20 MiB.
var ErrTooLarge = errors.New("imagetext: image larger than 20 MiB")

// ErrTruncated is returned, wrapped, with the entries read so far when part of
// the file went unread: a limit stopped the walk or cut a value, the file is
// damaged, or bytes follow the end of the image. Padding past a limit or
// hiding text after the end must not read as an image without text.
var ErrTruncated = errors.New("imagetext: text not fully read")

// Entry is one piece of text from an image. Kind says where it came from:
// "png-text", "png-ztxt", "png-itxt", "png-exif", "jpeg-exif", "jpeg-xmp",
// "jpeg-xmp-ext" or "jpeg-com". Key is the PNG keyword or the EXIF tag name,
// "XMP", "xmp-extension" or "Comment".
// Value is at most MaxValue bytes.
type Entry struct {
	Kind  string
	Key   review.Untrusted
	Value review.Untrusted
}

// Extract returns the text entries of a PNG or JPEG, in file order. It returns
// nil and no error for any other format, and ErrTooLarge for a PNG or JPEG
// over 20 MiB, so a caller can tell an image it could not scan from one with
// no text. When part of the file went unread it returns the entries it read
// and an error wrapping ErrTruncated.
func Extract(b []byte) ([]Entry, error) {
	isPNG := bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n"))
	isJPEG := bytes.HasPrefix(b, []byte("\xff\xd8\xff"))

	switch {
	case !isPNG && !isJPEG:
		return nil, nil
	case len(b) > maxInput:
		return nil, ErrTooLarge
	}

	var x extractor
	if isPNG {
		x.png(b[8:])
	} else {
		x.jpeg(b[2:])
	}

	if x.reason != "" {
		return x.entries, fmt.Errorf("%w: %s", ErrTruncated, x.reason)
	}

	return x.entries, nil
}

// extractor collects entries until maxTotal is reached. reason is why the
// walk first stopped short, or "".
type extractor struct {
	entries []Entry
	total   int
	full    bool
	ifd     int
	reason  string
}

func (x *extractor) truncate(reason string) {
	if x.reason == "" {
		x.reason = reason
	}
}

func (x *extractor) add(kind string, key, value []byte) {
	if x.full {
		return
	}

	if len(key) > maxValue || len(value) > maxValue {
		x.truncate("value over 64 KiB")
		key, value = key[:min(len(key), maxValue)], value[:min(len(value), maxValue)]
	}

	if room := maxTotal - x.total; len(key)+len(value) > room {
		x.full = true
		x.truncate("text over 256 KiB")

		if room == 0 {
			return
		}

		key = key[:min(len(key), room)]
		value = value[:room-len(key)]
	}

	x.total += len(key) + len(value)
	x.entries = append(x.entries, Entry{
		Kind:  kind,
		Key:   review.NewUntrusted(string(key)),
		Value: review.NewUntrusted(string(value)),
	})
}

// png walks the chunks after the signature up to IEND. CRCs are not checked: a
// reader that ignores them would still show the text.
func (x *extractor) png(b []byte) {
	for n := 0; !x.full; n++ {
		if n == maxSegments {
			x.truncate("more than 4096 chunks")

			return
		}

		typ, data, rest, ok := pngChunk(b)
		if !ok {
			x.truncate("file ends inside a chunk or before IEND")

			return
		}

		b = rest

		if typ == "IEND" {
			if len(b) > 0 {
				x.truncate("bytes after IEND")
			}

			return
		}

		x.pngText(typ, data)
	}
}

// pngChunk splits the chunk at the start of b into its type and data, and
// returns the bytes after its CRC. A missing CRC is tolerated; a chunk whose
// data runs past the end of b is not.
func pngChunk(b []byte) (string, []byte, []byte, bool) {
	if len(b) < 8 {
		return "", nil, nil, false
	}

	size := binary.BigEndian.Uint32(b)
	if int64(size) > int64(len(b)-8) {
		return "", nil, nil, false
	}

	end := 8 + int(size)

	return string(b[4:8]), b[8:end], b[min(end+4, len(b)):], true
}

func (x *extractor) pngText(typ string, data []byte) {
	switch typ {
	case "tEXt":
		key, text := cut(data)
		x.add(kindPNGText, key, text)
	case "zTXt":
		// One byte of compression method, 0 (zlib) being the only one.
		if key, rest := cut(data); len(rest) > 0 && rest[0] == 0 {
			x.add(kindPNGZText, key, inflate(rest[1:]))
		}
	case "iTXt":
		x.itxt(data)
	case "eXIf":
		x.tiff(kindPNGExif, data)
	}
}

// itxt reads keyword, compression flag and method, language tag, translated
// keyword and text.
func (x *extractor) itxt(data []byte) {
	key, rest := cut(data)
	if len(rest) < 2 {
		return
	}

	compressed, method := rest[0] == 1, rest[1]
	_, rest = cut(rest[2:])
	_, text := cut(rest)

	if compressed {
		if method != 0 {
			return
		}

		text = inflate(text)
	}

	x.add(kindPNGIText, key, text)
}

// cut splits b at its first NUL. Without one, all of b is the second part, so
// text in a malformed chunk is still reported.
func cut(b []byte) ([]byte, []byte) {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		return b[:i], b[i+1:]
	}

	return nil, b
}

// inflate decompresses a zlib stream, stopping one byte past maxValue so add
// cuts it. A corrupt stream yields what decoded before the error.
func inflate(b []byte) []byte {
	zr, err := zlib.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil
	}

	out, _ := io.ReadAll(io.LimitReader(zr, maxValue+1)) //nolint:errcheck // partial output is the point

	return out
}

// JPEG markers.
const (
	markerTEM  = 0x01
	markerRST0 = 0xD0
	markerRST7 = 0xD7
	markerSOI  = 0xD8
	markerEOI  = 0xD9
	markerSOS  = 0xDA
	markerAPP1 = 0xE1
	markerCOM  = 0xFE
)

// jpeg walks the markers after SOI up to EOI. It skips the compressed data
// after each start of scan, since a progressive JPEG has more segments, and
// so more room for text, between its scans.
func (x *extractor) jpeg(b []byte) {
	for n := 0; !x.full; n++ {
		if n == maxSegments {
			x.truncate("more than 4096 markers")

			return
		}

		marker, rest, ok := nextMarker(b)
		if !ok {
			x.truncate("file ends or breaks before EOI")

			return
		}

		switch {
		case marker == markerEOI:
			if len(rest) > 0 {
				x.truncate("bytes after EOI")
			}

			return
		case standalone(marker):
			b = rest

			continue
		}

		data, rest, ok := segmentData(rest)
		if !ok {
			x.truncate("segment runs past the end of the file")

			return
		}

		x.segment(marker, data)

		b = rest
		if marker == markerSOS {
			b = skipScan(b)
		}
	}
}

// standalone markers have no length or data after them.
func standalone(marker byte) bool {
	return marker == markerTEM || marker == markerSOI || isRST(marker)
}

func isRST(marker byte) bool { return marker >= markerRST0 && marker <= markerRST7 }

// skipScan skips compressed scan data up to the next marker. Inside it, 0xFF
// is followed by 0x00 (a stuffed byte) or a restart marker. It returns nil
// when no marker follows.
func skipScan(b []byte) []byte {
	for i := 0; i+1 < len(b); i++ {
		if next := b[i+1]; b[i] == 0xFF && next != 0x00 && next != 0xFF && !isRST(next) {
			return b[i:]
		}
	}

	return nil
}

// nextMarker reads the marker at the start of b and returns it with the bytes
// after it.
func nextMarker(b []byte) (byte, []byte, bool) {
	if len(b) == 0 || b[0] != 0xFF {
		return 0, nil, false
	}

	// Any number of 0xFF fill bytes may precede a marker. bytes.TrimLeft
	// would read the cutset as UTF-8 and strip the marker byte too.
	for len(b) > 0 && b[0] == 0xFF {
		b = b[1:]
	}

	if len(b) == 0 {
		return 0, nil, false
	}

	return b[0], b[1:], true
}

// segmentData splits a segment's data from the bytes after it. The length
// counts its own two bytes.
func segmentData(b []byte) ([]byte, []byte, bool) {
	if len(b) < 2 {
		return nil, nil, false
	}

	size := int(binary.BigEndian.Uint16(b))
	if size < 2 || size > len(b) {
		return nil, nil, false
	}

	return b[2:size], b[size:], true
}

func (x *extractor) segment(marker byte, data []byte) {
	const (
		exif   = "Exif\x00\x00"
		xmp    = "http://ns.adobe.com/xap/1.0/\x00"
		xmpExt = "http://ns.adobe.com/xmp/extension/\x00"
		// An Extended XMP part starts with a 32-byte GUID, then the full
		// length and this part's offset, 4 bytes each.
		xmpExtHeader = 32 + 4 + 4
	)

	switch {
	case marker == markerAPP1 && bytes.HasPrefix(data, []byte(exif)):
		x.tiff(kindJPEGExif, data[len(exif):])
	case marker == markerAPP1 && bytes.HasPrefix(data, []byte(xmp)):
		x.add(kindJPEGXMP, []byte("XMP"), data[len(xmp):])
	case marker == markerAPP1 && bytes.HasPrefix(data, []byte(xmpExt)):
		// XMP past one segment's 64 KiB goes on in parts; each part is read
		// on its own, as readers join them only when the GUID matches.
		if part := data[len(xmpExt):]; len(part) >= xmpExtHeader {
			x.add(kindJPEGXMPExt, []byte("xmp-extension"), part[xmpExtHeader:])
		}
	case marker == markerCOM:
		x.add(kindJPEGCom, []byte("Comment"), data)
	}
}

// TIFF tags and field types read.
const (
	tagExifIFD     = 0x8769
	tagUserComment = 0x9286
	tagXPTitle     = 0x9C9B
	tagXPSubject   = 0x9C9F

	typeByte      = 1
	typeASCII     = 2
	typeUndefined = 7
)

// tiff reads IFD0 and the Exif sub-IFD of a TIFF structure. Other IFDs (the
// thumbnail, GPS, interoperability) are not followed, so no chain of offsets
// can loop.
func (x *extractor) tiff(kind string, b []byte) {
	if len(b) < 8 {
		return
	}

	var bo binary.ByteOrder

	switch string(b[:2]) {
	case "II":
		bo = binary.LittleEndian
	case "MM":
		bo = binary.BigEndian
	default:
		return
	}

	if bo.Uint16(b[2:]) != 42 {
		return
	}

	ifd0 := bo.Uint32(b[4:])
	if sub := x.readIFD(kind, b, bo, ifd0, true); sub != 0 && sub != ifd0 {
		x.readIFD(kind, b, bo, sub, false)
	}
}

// readIFD reads the directory at off. In IFD0 (top) it returns the Exif
// sub-IFD's offset, or 0.
func (x *extractor) readIFD(kind string, b []byte, bo binary.ByteOrder, off uint32, top bool) uint32 {
	if uint64(off)+2 > uint64(len(b)) {
		return 0
	}

	n := int(bo.Uint16(b[off:]))
	pos := int(off) + 2

	var sub uint32

	for range n {
		// An entry count past the end of b claims bytes the file does not
		// have, so stopping there hides nothing.
		if x.full || len(b)-pos < 12 {
			break
		}

		if x.ifd == maxIFDEntries {
			x.truncate("more than 512 EXIF entries")

			break
		}

		x.ifd++
		e := b[pos : pos+12]
		pos += 12

		if tag := bo.Uint16(e); top && tag == tagExifIFD {
			sub = bo.Uint32(e[8:])
		} else if text, ok := x.fieldText(b, bo, e); ok {
			x.add(kind, []byte(tagName(tag)), text)
		}
	}

	return sub
}

// fieldText returns the text of a 12-byte IFD entry: any ASCII field, the
// UserComment after its 8-byte character-code header, and the UTF-16LE
// Windows XP fields.
func (x *extractor) fieldText(b []byte, bo binary.ByteOrder, e []byte) ([]byte, bool) {
	tag, typ, count := bo.Uint16(e), bo.Uint16(e[2:]), bo.Uint32(e[4:])
	oneByte := typ == typeByte || typ == typeUndefined

	switch {
	case typ == typeASCII:
		return bytes.TrimRight(x.fieldBytes(b, bo, e, count), "\x00"), true
	case tag == tagUserComment && oneByte:
		v := x.fieldBytes(b, bo, e, count)
		if len(v) < 8 {
			return nil, false
		}

		return bytes.TrimRight(v[8:], "\x00 "), true
	case tag >= tagXPTitle && tag <= tagXPSubject && oneByte:
		return utf16LE(x.fieldBytes(b, bo, e, count)), true
	default:
		return nil, false
	}
}

// fieldBytes returns the bytes of a field of one-byte units: in the entry
// itself when they fit in its four value bytes, else at the offset held there.
// It reads at most maxValue bytes. The cut is recorded here, before fieldText
// trims or decodes: 64 KiB of padding trims to a blank value that add would
// take for whole. An offset outside b yields nil.
func (x *extractor) fieldBytes(b []byte, bo binary.ByteOrder, e []byte, count uint32) []byte {
	if count <= 4 {
		return e[8 : 8+count]
	}

	if count > maxValue {
		x.truncate("value over 64 KiB")
	}

	off, n := uint64(bo.Uint32(e[8:])), uint64(min(count, maxValue))
	if off+n > uint64(len(b)) {
		return nil
	}

	return b[off : off+n]
}

func utf16LE(b []byte) []byte {
	units := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		units = append(units, binary.LittleEndian.Uint16(b[i:]))
	}

	return bytes.TrimRight([]byte(string(utf16.Decode(units))), "\x00")
}

// tagName names the tags that commonly hold text; any other is "Tag 0xXXXX".
func tagName(tag uint16) string {
	switch tag {
	case 0x010D:
		return "DocumentName"
	case 0x010E:
		return "ImageDescription"
	case 0x010F:
		return "Make"
	case 0x0110:
		return "Model"
	case 0x0131:
		return "Software"
	case 0x0132:
		return "DateTime"
	case 0x013B:
		return "Artist"
	case 0x013C:
		return "HostComputer"
	case 0x8298:
		return "Copyright"
	case 0x9003:
		return "DateTimeOriginal"
	case 0x9004:
		return "DateTimeDigitized"
	case tagUserComment:
		return "UserComment"
	case 0x9C9B:
		return "XPTitle"
	case 0x9C9C:
		return "XPComment"
	case 0x9C9D:
		return "XPAuthor"
	case 0x9C9E:
		return "XPKeywords"
	case 0x9C9F:
		return "XPSubject"
	case 0xA420:
		return "ImageUniqueID"
	default:
		return fmt.Sprintf("Tag 0x%04X", tag)
	}
}
