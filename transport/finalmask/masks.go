package finalmask

// The masks register themselves.
import (
	_ "github.com/metacubex/mihomo/transport/finalmask/custom"
	_ "github.com/metacubex/mihomo/transport/finalmask/fragment"
	_ "github.com/metacubex/mihomo/transport/finalmask/mkcplegacy"
	_ "github.com/metacubex/mihomo/transport/finalmask/noise"
	_ "github.com/metacubex/mihomo/transport/finalmask/proxyprotocol"
	_ "github.com/metacubex/mihomo/transport/finalmask/realm"
	_ "github.com/metacubex/mihomo/transport/finalmask/salamander"
	_ "github.com/metacubex/mihomo/transport/finalmask/sudoku"
	_ "github.com/metacubex/mihomo/transport/finalmask/turn"
	_ "github.com/metacubex/mihomo/transport/finalmask/udphop"
	_ "github.com/metacubex/mihomo/transport/finalmask/xdns"
	_ "github.com/metacubex/mihomo/transport/finalmask/xicmp"
	_ "github.com/metacubex/mihomo/transport/finalmask/xmc"
)
