package geodata

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/metacubex/mihomo/common/singleflight"
	"github.com/metacubex/mihomo/component/geodata/router"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

var (
	geoMode        bool
	geoLoaderName  = "memconservative"
	geoSiteMatcher = "succinct"
)

//  geoLoaderName = "standard"

func GeodataMode() bool {
	return geoMode
}

func LoaderName() string {
	return geoLoaderName
}

func SiteMatcherName() string {
	return geoSiteMatcher
}

func SetGeodataMode(newGeodataMode bool) {
	geoMode = newGeodataMode
}

func SetLoader(newLoader string) {
	if newLoader == "memc" {
		newLoader = "memconservative"
	}
	geoLoaderName = newLoader
}

func SetSiteMatcher(newMatcher string) {
	switch newMatcher {
	case "mph", "hybrid":
		geoSiteMatcher = "mph"
	default:
		geoSiteMatcher = "succinct"
	}
}

// verifyGeodataReader checks the wire format of a GeoSiteList or a GeoIPList,
// both a list of entries with a country code and a list of messages. It holds
// one entry at a time and builds no matcher.
func verifyGeodataReader(r io.Reader, fileSize int64, item proto.Message) error {
	if fileSize == 0 {
		return fmt.Errorf("invalid geodata file: empty file")
	}

	limited := &io.LimitedReader{R: r, N: fileSize}
	br := bufio.NewReader(limited)
	remaining := func() int64 { return limited.N + int64(br.Buffered()) }
	var entry []byte

	for remaining() > 0 {
		offset := fileSize - remaining()
		// Each top-level entry starts with 0x0A (protobuf field 1, wire type 2).
		tag, err := br.ReadByte()
		if err != nil {
			return fmt.Errorf("invalid geodata file: %w", err)
		}
		if tag != 0x0A {
			return fmt.Errorf("invalid geodata file: unexpected byte 0x%02X at offset %d", tag, offset)
		}
		size, err := binary.ReadUvarint(br)
		if err != nil {
			return fmt.Errorf("invalid geodata file: entry length at offset %d: %w", offset, err)
		}
		if size > uint64(remaining()) {
			return fmt.Errorf("invalid geodata file: truncated entry at offset %d", offset)
		}
		if uint64(cap(entry)) < size {
			entry = make([]byte, size)
		}
		entry = entry[:size]
		if _, err = io.ReadFull(br, entry); err != nil {
			return fmt.Errorf("invalid geodata file: truncated entry at offset %d: %w", offset, err)
		}
		if err = verifyGeodataEntry(entry, item); err != nil {
			return fmt.Errorf("invalid geodata file: entry at offset %d: %w", offset, err)
		}
	}

	return nil
}

// verifyGeodataEntry decodes the list items one by one into item, like the
// loader does, but keeps none of them.
func verifyGeodataEntry(entry []byte, item proto.Message) error {
	hasCode := false
	for len(entry) > 0 {
		num, typ, n := protowire.ConsumeTag(entry)
		if n < 0 {
			return protowire.ParseError(n)
		}
		if !num.IsValid() {
			return fmt.Errorf("invalid field number %d", num)
		}
		entry = entry[n:]
		if n = protowire.ConsumeFieldValue(num, typ, entry); n < 0 {
			return protowire.ParseError(n)
		}
		switch num {
		case 1: // country_code
			code, m := protowire.ConsumeBytes(entry[:n])
			if typ != protowire.BytesType || m < 0 || len(code) == 0 || !utf8.Valid(code) {
				return fmt.Errorf("invalid country code")
			}
			hasCode = true
		case 2: // domain or cidr
			data, m := protowire.ConsumeBytes(entry[:n])
			if typ != protowire.BytesType || m < 0 {
				return fmt.Errorf("invalid list item")
			}
			if err := proto.Unmarshal(data, item); err != nil {
				return err
			}
		}
		entry = entry[n:]
	}
	if !hasCode {
		return fmt.Errorf("no country code")
	}
	return nil
}

func verifyGeodataFile(path string, item proto.Message) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return err
	}
	return verifyGeodataReader(f, info.Size(), item)
}

func VerifyGeoSiteBytes(data []byte) error {
	return verifyGeodataReader(bytes.NewReader(data), int64(len(data)), &router.Domain{})
}

func VerifyGeoIPBytes(data []byte) error {
	return verifyGeodataReader(bytes.NewReader(data), int64(len(data)), &router.CIDR{})
}

func Verify(name string) error {
	switch name {
	case C.GeositeName:
		return verifyGeodataFile(C.Path.GeoSite(), &router.Domain{})
	case C.GeoipName:
		return verifyGeodataFile(C.Path.GeoIP(), &router.CIDR{})
	default:
		return fmt.Errorf("not support name")
	}
}

var loadGeoSiteMatcherListSF = singleflight.Group[[]*router.Domain]{StoreResult: true}
var loadGeoSiteMatcherSF = singleflight.Group[router.DomainMatcher]{StoreResult: true}

func LoadGeoSiteMatcher(countryCode string) (router.DomainMatcher, error) {
	if countryCode == "" {
		return nil, fmt.Errorf("country code could not be empty")
	}

	not := false
	if countryCode[0] == '!' {
		not = true
		countryCode = countryCode[1:]
		if countryCode == "" {
			return nil, fmt.Errorf("country code could not be empty")
		}
	}
	countryCode = strings.ToLower(countryCode)

	parts := strings.Split(countryCode, "@")
	listName := strings.TrimSpace(parts[0])
	attrVal := parts[1:]
	attrs := parseAttrs(attrVal)

	if listName == "" {
		return nil, fmt.Errorf("empty listname in rule: %s", countryCode)
	}

	matcherName := listName
	if !attrs.IsEmpty() {
		matcherName += "@" + attrs.String()
	}
	matcher, err, shared := loadGeoSiteMatcherSF.Do(matcherName, func() (router.DomainMatcher, error) {
		log.Infoln("Load GeoSite rule: %s", matcherName)
		domains, err, shared := loadGeoSiteMatcherListSF.Do(listName, func() ([]*router.Domain, error) {
			geoLoader, err := GetGeoDataLoader(geoLoaderName)
			if err != nil {
				return nil, err
			}
			return geoLoader.LoadGeoSite(listName)
		})
		if err != nil {
			if !shared {
				loadGeoSiteMatcherListSF.Forget(listName) // don't store the error result
			}
			return nil, err
		}

		if attrs.IsEmpty() {
			if strings.Contains(countryCode, "@") {
				log.Warnln("empty attribute list: %s", countryCode)
			}
		} else {
			filteredDomains := make([]*router.Domain, 0, len(domains))
			hasAttrMatched := false
			for _, domain := range domains {
				if attrs.Match(domain) {
					hasAttrMatched = true
					filteredDomains = append(filteredDomains, domain)
				}
			}
			if !hasAttrMatched {
				log.Warnln("attribute match no rule: geosite: %s", countryCode)
			}
			domains = filteredDomains
		}

		/**
		linear: linear algorithm
		matcher, err := router.NewDomainMatcher(domains)
		mph：minimal perfect hash algorithm
		*/
		if geoSiteMatcher == "mph" {
			return router.NewMphMatcherGroup(domains)
		} else {
			return router.NewSuccinctMatcherGroup(domains)
		}
	})
	if err != nil {
		if !shared {
			loadGeoSiteMatcherSF.Forget(matcherName) // don't store the error result
		}
		return nil, err
	}
	if not {
		matcher = router.NewNotDomainMatcherGroup(matcher)
	}

	return matcher, nil
}

var loadGeoIPMatcherSF = singleflight.Group[router.IPMatcher]{StoreResult: true}

func LoadGeoIPMatcher(country string) (router.IPMatcher, error) {
	if len(country) == 0 {
		return nil, fmt.Errorf("country code could not be empty")
	}

	not := false
	if country[0] == '!' {
		not = true
		country = country[1:]
	}
	country = strings.ToLower(country)

	matcher, err, shared := loadGeoIPMatcherSF.Do(country, func() (router.IPMatcher, error) {
		log.Infoln("Load GeoIP rule: %s", country)
		geoLoader, err := GetGeoDataLoader(geoLoaderName)
		if err != nil {
			return nil, err
		}
		cidrList, err := geoLoader.LoadGeoIP(country)
		if err != nil {
			return nil, err
		}
		return router.NewGeoIPMatcher(cidrList)
	})
	if err != nil {
		if !shared {
			loadGeoIPMatcherSF.Forget(country) // don't store the error result
			log.Warnln("Load GeoIP rule: %s", country)
		}
		return nil, err
	}
	if not {
		matcher = router.NewNotIpMatcherGroup(matcher)
	}
	return matcher, nil
}

func ClearGeoSiteCache() {
	loadGeoSiteMatcherListSF.Reset()
	loadGeoSiteMatcherSF.Reset()
}

func ClearGeoIPCache() {
	loadGeoIPMatcherSF.Reset()
}
