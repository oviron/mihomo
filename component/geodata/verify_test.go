package geodata

import (
	"testing"

	"github.com/metacubex/mihomo/component/geodata/router"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestVerifyGeodataBytes(t *testing.T) {
	site, err := proto.Marshal(&router.GeoSiteList{Entry: []*router.GeoSite{
		{CountryCode: "CN", Domain: []*router.Domain{{Type: router.Domain_Domain, Value: "example.cn"}}},
		{CountryCode: "TEST", Domain: []*router.Domain{{Type: router.Domain_Full, Value: "example.com"}}},
	}})
	require.NoError(t, err)
	ip, err := proto.Marshal(&router.GeoIPList{Entry: []*router.GeoIP{
		{CountryCode: "CN", Cidr: []*router.CIDR{{Ip: []byte{192, 0, 2, 0}, Prefix: 24}}},
	}})
	require.NoError(t, err)

	require.NoError(t, VerifyGeoSiteBytes(site))
	require.NoError(t, VerifyGeoIPBytes(ip))

	for name, data := range map[string][]byte{
		"empty":           nil,
		"html":            []byte("<html>404</html>"),
		"truncated":       site[:len(site)-1],
		"trailing":        append(append([]byte(nil), site...), 0x0A),
		"zero length":     {0x0A, 0x00},
		"no country code": {0x0A, 0x02, 0x12, 0x00},
		"bad list item":   {0x0A, 0x07, 0x0A, 0x02, 'C', 'N', 0x12, 0x01, 0xFF},
		"length overflow": {0x0A, 0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02, 0x0A, 0x00},
		"negative length": {0x0A, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01},
	} {
		require.Error(t, VerifyGeoSiteBytes(data), name)
		require.Error(t, VerifyGeoIPBytes(data), name)
	}

	// a domain attribute that does not decode
	require.Error(t, VerifyGeoSiteBytes([]byte{0x0A, 0x09, 0x0A, 0x02, 'C', 'N', 0x12, 0x03, 0x1A, 0x01, 0xFF}))
}
