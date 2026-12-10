package encoder

import (
	"errors"
	"strings"

	"github.com/luk3skyw4lker/go-jwt/v2/utils"
)

var (
	ErrBreakLineInvalidChar      = errors.New("\\n is a invalid character for a base64 alphabet")
	ErrCarriageReturnInvalidChar = errors.New("\\r is a invalid character for a base64 alphabet")
	ErrGenericInvalidChar        = errors.New("invalid character in the alphabet")
	ErrNoData                    = errors.New("no data provided to encode")
	ErrWrongPadding              = errors.New("padding is wrong for base64url pattern")
	ErrCharOutsideAlphabet       = errors.New("char is outside of base64url alphabet")

	// ErrNonCanonicalEncoding reports input whose last character sets bits
	// that no decoded byte uses. Such input decodes to the same bytes as the
	// canonical encoding, so accepting it would give one value many spellings.
	ErrNonCanonicalEncoding = errors.New("base64url input is not canonically encoded")
)

// This is the URL safe version of base64, which is the one commonly used for JWT generation
var Base64URLAlphabet string = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
var padChar rune = '='

type Encoder struct {
	alphabet      []string
	bytesAlphabet [64]byte
	decodeMap     [256]byte
}

func MustNewEncoder(alphabet string) *Encoder {
	return utils.Must((NewEncoder(alphabet)))
}

func NewEncoder(alphabet string) (*Encoder, error) {
	enc := Encoder{
		alphabet: strings.Split(alphabet, ""),
	}

	copy(enc.bytesAlphabet[:], alphabet)
	copy(enc.decodeMap[:], decodeMapInitialize)

	for i := 0; i < len(alphabet); i++ {
		switch alphabet[i] {
		case '\n':
			return nil, ErrBreakLineInvalidChar
		case '\r':
			return nil, ErrCarriageReturnInvalidChar
		case invalidIndex:
			return nil, ErrGenericInvalidChar
		}

		enc.decodeMap[alphabet[i]] = uint8(i)
	}

	// The padding character is deliberately left out of the decode map:
	// DecodeBase64Url strips well-formed trailing padding itself, and an '='
	// anywhere else must be rejected rather than decoded as a zero.

	return &enc, nil
}

func (e *Encoder) addRemainingSmallBlock(data, result []byte, remaining, j, i int) ([]byte, uint) {
	val := uint(data[j]) << 16
	if remaining == 2 {
		val |= uint(data[j+1]) << 8
	}

	result[i] = e.bytesAlphabet[val>>18&0x3f]
	result[i+1] = e.bytesAlphabet[val>>12&0x3f]

	return result, val
}

func (e *Encoder) EncodeBase64Url(data []byte, shouldPad bool) (string, error) {
	if len(data) == 0 {
		return "", ErrNoData
	}

	result := make([]byte, encodedLen(len(data), shouldPad))
	i, j := 0, 0
	// This is to reduce the number to the closest multiple of 3 before it
	// like if the length of data is 32 this will result in 30
	n := (len(data) / 3) * 3
	for j < n {
		val := uint(data[j])<<16 | uint(data[j+1])<<8 | uint(data[j+2])

		result[i] = e.bytesAlphabet[val>>18&0x3f]
		result[i+1] = e.bytesAlphabet[val>>12&0x3f]
		result[i+2] = e.bytesAlphabet[val>>6&0x3f]
		result[i+3] = e.bytesAlphabet[val&0x3f]

		j += 3
		i += 4
	}

	switch remaining := len(data) - j; remaining {
	case 0:
		return string(result), nil
	case 2:
		result, val := e.addRemainingSmallBlock(data, result, remaining, j, i)

		result[i+2] = e.bytesAlphabet[val>>6&0x3F]
		if shouldPad {
			result[i+3] = byte(padChar)
		}
	case 1:
		result, _ = e.addRemainingSmallBlock(data, result, remaining, j, i)

		if shouldPad {
			result[i+2] = byte(padChar)
			result[i+3] = byte(padChar)
		}
	}

	return string(result), nil
}

func (e *Encoder) EncodeBase64UrlString(data string, shouldPad bool) (string, error) {
	if data == "" {
		return "", ErrNoData
	}

	return e.EncodeBase64Url([]byte(data), shouldPad)
}

// DecodeBase64Url decodes base64url text, with or without padding.
//
// The padded argument is accepted for compatibility and not consulted: padding
// is data, so whether it is present is read from the input rather than
// promised by the caller. It used to be neither read nor honoured, which left
// every padded string decoding to one or two trailing zero bytes too many —
// enough to make a padded token fail to verify against its own signature.
//
// Decoding is strict, like encoding/base64's Strict mode: padding, when
// present, must be exactly what completes the final group, '=' may appear
// nowhere else, and the unused low bits of a two- or three-character final
// group must be zero. Each byte string therefore has exactly one unpadded and
// one padded spelling. Callers that must refuse padding altogether, such as
// JWS segments (RFC 7515 §2), have to check for it themselves.
func (e *Encoder) DecodeBase64Url(data string, padded bool) ([]byte, error) {
	if trimmed := strings.TrimRight(data, string(padChar)); len(trimmed) != len(data) {
		pads := len(data) - len(trimmed)
		if len(data)%4 != 0 || pads > 2 || len(trimmed)%4 == 0 {
			return nil, ErrWrongPadding
		}
		data = trimmed
	}
	if strings.ContainsRune(data, padChar) {
		return nil, ErrWrongPadding
	}

	dataLen := len(data)
	remainder := dataLen % 4

	// A single leftover character cannot be the tail of any base64 encoding:
	// six bits are not enough to have produced a byte.
	if remainder == 1 {
		return nil, ErrWrongPadding
	}

	// Calculate output length based on input length to avoid having to add the padding back in
	outputLen := (dataLen / 4) * 3
	if remainder > 0 {
		outputLen += remainder - 1
	}

	result := make([]byte, outputLen)
	i, j := 0, 0

	// Process complete 4-character blocks
	completeBlocks := dataLen - remainder
	for i < completeBlocks {
		firstCode, err := e.codeAt(data, i)
		if err != nil {
			return nil, err
		}
		secondCode, err := e.codeAt(data, i+1)
		if err != nil {
			return nil, err
		}
		thirdCode, err := e.codeAt(data, i+2)
		if err != nil {
			return nil, err
		}
		fourthCode, err := e.codeAt(data, i+3)
		if err != nil {
			return nil, err
		}

		buffer := firstCode<<18 | secondCode<<12 | thirdCode<<6 | fourthCode

		result[j] = byte(buffer >> 16)
		result[j+1] = byte((buffer >> 8) & 0xff)
		result[j+2] = byte(buffer & 0xff)

		i += 4
		j += 3
	}

	// Handle remaining characters (unpadded case)
	if remainder == 2 {
		firstCode, err := e.codeAt(data, i)
		if err != nil {
			return nil, err
		}
		secondCode, err := e.codeAt(data, i+1)
		if err != nil {
			return nil, err
		}

		// Only the top two bits of the second character are used.
		if secondCode&0x0f != 0 {
			return nil, ErrNonCanonicalEncoding
		}

		buffer := firstCode<<18 | secondCode<<12
		result[j] = byte(buffer >> 16)
	} else if remainder == 3 {
		firstCode, err := e.codeAt(data, i)
		if err != nil {
			return nil, err
		}
		secondCode, err := e.codeAt(data, i+1)
		if err != nil {
			return nil, err
		}
		thirdCode, err := e.codeAt(data, i+2)
		if err != nil {
			return nil, err
		}

		// Only the top four bits of the third character are used.
		if thirdCode&0x03 != 0 {
			return nil, ErrNonCanonicalEncoding
		}

		buffer := firstCode<<18 | secondCode<<12 | thirdCode<<6
		result[j] = byte(buffer >> 16)
		result[j+1] = byte((buffer >> 8) & 0xff)
	}

	return result, nil
}

// codeAt maps the character at index i to its six-bit value.
//
// It indexes bytes rather than runes: every character of the alphabet is
// ASCII, so any byte of a multi-byte character is outside it and is rejected
// by the decode map. Converting the whole string to runes to read one
// character, as this once did, also made decoding quadratic in the length of
// the input.
func (e *Encoder) codeAt(data string, i int) (int, error) {
	return getBase64Code(int(data[i]), e.decodeMap)
}
