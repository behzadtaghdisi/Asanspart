package snitest

// Entry is a site in the ready list of SNI candidates.
type Entry struct {
	Domain   string `json:"domain"`
	Category string `json:"category"`
	// Popular marks the names everyone copies from tutorials: they work,
	// but censors know them well and watch their traffic patterns.
	Popular bool `json:"popular,omitempty"`
}

// Catalog is the ready list. None of it is trusted as is: every name is
// tested from the node before use (TLS 1.3, HTTP/2, X25519, certificate,
// redirects, latency), and the best names for a node are usually the ones
// the neighbour scan finds in its own data centre.
var Catalog = func() []Entry {
	var out []Entry
	add := func(cat string, popular bool, names ...string) {
		for _, n := range names {
			out = append(out, Entry{Domain: n, Category: cat, Popular: popular})
		}
	}
	// The usual ones from every tutorial.
	add("popular", true,
		"www.speedtest.net", "www.microsoft.com", "www.apple.com", "discord.com", "www.cloudflare.com",
		"dl.google.com", "www.yahoo.com", "addons.mozilla.org", "www.lovelive-anime.jp", "www.samsung.com",
		"www.amazon.com", "www.google.com", "github.com", "www.icloud.com", "gateway.icloud.com",
		"swdist.apple.com", "www.tesla.com", "www.nvidia.com", "aws.amazon.com", "www.bing.com")
	// Hardware and electronics makers.
	add("hardware", false,
		"www.amd.com", "www.intel.com", "www.dell.com", "www.hp.com", "www.lenovo.com", "www.asus.com",
		"www.logitech.com", "www.razer.com", "www.corsair.com", "www.westerndigital.com", "www.seagate.com",
		"www.kingston.com", "www.gigabyte.com", "www.msi.com", "www.philips.com", "www.bosch.com",
		"www.canon.com", "www.nikon.com", "www.epson.com", "www.lg.com", "www.xiaomi.com", "www.oneplus.com",
		"www.synology.com", "www.qnap.com", "www.tp-link.com", "www.netgear.com", "www.ubnt.com")
	// Software, developers and open source.
	add("software", false,
		"www.oracle.com", "www.ibm.com", "www.redhat.com", "ubuntu.com", "www.debian.org", "archlinux.org",
		"www.kernel.org", "fedoraproject.org", "www.python.org", "go.dev", "www.rust-lang.org",
		"www.postgresql.org", "www.php.net", "www.jetbrains.com", "www.docker.com", "hub.docker.com",
		"www.mozilla.org", "www.videolan.org", "www.blender.org", "www.gimp.org", "www.libreoffice.org",
		"www.virtualbox.org", "www.7-zip.org", "www.wireshark.org", "www.gnu.org", "www.apache.org",
		"www.eclipse.org", "www.qt.io", "www.unity.com", "www.unrealengine.com", "www.autodesk.com",
		"www.adobe.com", "www.sap.com", "www.vmware.com", "www.atlassian.com", "www.gitlab.com",
		"learn.microsoft.com", "update.microsoft.com", "www.office.com", "www.xbox.com")
	// Hosting and cloud companies: often in the same data centres as nodes.
	add("hosting", false,
		"www.hetzner.com", "www.ovhcloud.com", "www.scaleway.com", "www.digitalocean.com", "www.vultr.com",
		"www.linode.com", "www.ionos.de", "www.strato.de", "www.netcup.de", "www.contabo.com",
		"www.leaseweb.com", "www.hostinger.com", "www.upcloud.com", "www.time4vps.com", "www.aruba.it",
		"www.transip.nl", "www.one.com", "www.gandi.net", "www.namecheap.com", "www.godaddy.com")
	// Internet bodies and reference sites.
	add("internet", false,
		"www.wikipedia.org", "www.wikimedia.org", "www.mediawiki.org", "www.openstreetmap.org", "www.w3.org",
		"www.ietf.org", "www.iana.org", "www.icann.org", "www.ripe.net", "www.arin.net", "www.apnic.net",
		"www.letsencrypt.org", "www.eff.org", "www.isc.org", "www.nlnetlabs.nl")
	// Universities (mostly their own networks).
	add("university", false,
		"www.ethz.ch", "www.epfl.ch", "www.tum.de", "www.uni-heidelberg.de", "www.lmu.de", "www.kit.edu",
		"www.tudelft.nl", "www.uva.nl", "www.kth.se", "www.helsinki.fi", "www.aalto.fi", "www.ox.ac.uk",
		"www.cam.ac.uk", "www.ucl.ac.uk", "www.uio.no", "www.ku.dk", "www.univie.ac.at", "www.u-tokyo.ac.jp")
	// Games.
	add("games", false,
		"www.ea.com", "www.ubisoft.com", "www.epicgames.com", "store.steampowered.com", "www.blizzard.com",
		"www.riotgames.com", "www.nintendo.com", "www.playstation.com", "www.rockstargames.com",
		"www.bethesda.net", "www.gog.com", "www.square-enix.com", "www.bandainamco.com", "www.capcom.com",
		"www.sega.com", "www.konami.com", "www.wargaming.net", "www.cdprojekt.com")
	// Companies, cars, airlines, shops.
	add("business", false,
		"www.bmw.com", "www.mercedes-benz.com", "www.audi.com", "www.volkswagen.com", "www.porsche.com",
		"www.toyota.com", "www.volvocars.com", "www.lufthansa.com", "www.klm.com", "www.emirates.com",
		"www.qatarairways.com", "www.turkishairlines.com", "www.ikea.com", "www.zara.com", "www.hm.com",
		"www.adidas.com", "www.puma.com", "www.lego.com", "www.nestle.com", "www.unilever.com",
		"www.siemens.com", "www.abb.com", "www.maersk.com", "www.dhl.com", "www.ups.com")
	// Japanese and Asian sites (low latency from Asian nodes).
	add("asia", false,
		"www.sony.com", "www.nintendo.co.jp", "www.rakuten.co.jp", "www.yahoo.co.jp", "www.nikkei.com",
		"www.toshiba.co.jp", "www.panasonic.com", "www.hitachi.com", "www.fujitsu.com", "www.nec.com",
		"www.line.me", "www.naver.com", "www.kakaocorp.com", "www.singtel.com", "www.grab.com")
	// Static files and libraries many apps load (looks like ordinary app
	// traffic).
	add("cdn", false,
		"cdn.jsdelivr.net", "unpkg.com", "fonts.gstatic.com", "www.gstatic.com", "ajax.googleapis.com",
		"cdnjs.cloudflare.com", "code.jquery.com", "static.cloudflareinsights.com", "js.stripe.com",
		"www.googletagmanager.com")
	return out
}()

// Categories are the names of the catalog's groups, in order.
var Categories = []string{"popular", "hardware", "software", "hosting", "internet", "university", "games", "business", "asia", "cdn"}

func popular(domain string) bool {
	for _, e := range Catalog {
		if e.Domain == domain {
			return e.Popular
		}
	}
	return false
}
