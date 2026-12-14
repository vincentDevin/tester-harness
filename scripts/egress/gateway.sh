#!/bin/sh
# Egress gateway for one engagement's sandbox. The sandbox's only network is
# internal and routes through here: forwarding is allowed to the engagement's
# scope (EGRESS_ALLOW_CIDRS) and to addresses pinned to scoped names by the
# signed Rules of Engagement (EGRESS_DNS_PINS), with explicit IPv4 exclusions
# (EGRESS_EXCLUDED_CIDRS) taking precedence. Only operator-owned passive recon
# names (EGRESS_OPERATOR_HOSTS) add dynamic DNS answers to dns4.
# Everything else, private, link-local and metadata ranges included, is
# dropped and recorded in the denied4 set.
#
# With EGRESS_CAPTURE=1 the gateway also runs the capture proxy on port 3128
# of the sandbox side, as the capture user, in a /run/capture that user owns.
# The proxy's own connections pass the same checks as forwarded traffic, and
# it resolves through this gateway's resolver. It serves once install-ca has
# given it its CA.
#
# With EGRESS_RELAY=1 (no capture CA) the gateway runs the same binary in
# chain-relay mode on port 3128, tunnelling sandbox HTTP clients through the
# operator-supplied proxy chain (HARNESS_EGRESS_PROXY_CHAIN).
set -eu

valid_list() { # $1 = comma list, $2 = allowed character class
	case "$1" in *[!$2,]*) echo "gateway: refusing malformed value: $1" >&2; exit 64 ;; esac
}
ALLOW_CIDRS="${EGRESS_ALLOW_CIDRS:-}"
EXCLUDED_CIDRS="${EGRESS_EXCLUDED_CIDRS:-}"
ALLOW_HOSTS="${EGRESS_ALLOW_HOSTS:-}"
OPERATOR_HOSTS="${EGRESS_OPERATOR_HOSTS:-}"
DNS_PINS="${EGRESS_DNS_PINS:-}"
PINNED_IPS="${EGRESS_PINNED_IPS:-}"
valid_list "$ALLOW_CIDRS" '0-9./'
valid_list "$EXCLUDED_CIDRS" '0-9./'
valid_list "$ALLOW_HOSTS" '-a-z0-9.'
valid_list "$OPERATOR_HOSTS" '-a-z0-9.'
valid_list "$DNS_PINS" '-a-z0-9.=;'
valid_list "$PINNED_IPS" '0-9.'
CAPTURE="${EGRESS_CAPTURE:-0}"
case "$CAPTURE" in 0 | 1) ;; *) echo "gateway: refusing malformed value: EGRESS_CAPTURE=$CAPTURE" >&2; exit 64 ;; esac
RELAY="${EGRESS_RELAY:-0}"
case "$RELAY" in 0 | 1) ;; *) echo "gateway: refusing malformed value: EGRESS_RELAY=$RELAY" >&2; exit 64 ;; esac

out_if=$(ip -4 route show default | awk '{for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit }}')
int_if=$(ip -4 -o addr show | awk -v out="$out_if" '$2 != "lo" && $2 != out { print $2; exit }')
int_ip=$(ip -4 -o addr show dev "$int_if" | awk '{ split($4, a, "/"); print a[1]; exit }')
upstream=$(awk '/^nameserver/ { print $2; exit }' /etc/resolv.conf)
if [ -z "$out_if" ] || [ -z "$int_if" ] || [ -z "$int_ip" ] || [ -z "$upstream" ]; then
	echo "gateway: cannot identify interfaces (out=$out_if int=$int_if ip=$int_ip dns=$upstream)" >&2
	exit 65
fi

proxy_input="" capture_chains=""
if [ "$CAPTURE" = 1 ]; then
	if ! su-exec capture test -w /run/capture; then
		echo "gateway: capture needs /run/capture writable by the capture user" >&2
		exit 66
	fi
	proxy_input="iifname \"$int_if\" tcp dport 3128 accept"
elif [ "$RELAY" = 1 ]; then
	proxy_input="iifname \"$int_if\" tcp dport 3128 accept"
fi
if [ "$CAPTURE" = 1 ]; then
	capture_chains="chain output {
		type filter hook output priority 0; policy accept;
		meta skuid $(id -u capture) jump proxy
	}
	chain proxy {
		oifname \"lo\" accept
		ct state established,related accept
		meta nfproto ipv6 drop
		ip daddr @excluded4 update @denied4 { ip daddr } counter drop
		ip daddr @scope4 accept
		ip daddr @pinned4 accept
		ip daddr @private4 update @denied4 { ip daddr } counter drop
		ip daddr @dns4 accept
		update @denied4 { ip daddr } counter drop
	}"
fi

scope_elems=$(printf '%s' "$ALLOW_CIDRS" | tr ',' ' ' | awk '{ for (i = 1; i <= NF; i++) printf "%s%s", (i > 1 ? ", " : ""), $i }')
excluded_elems=$(printf '%s' "$EXCLUDED_CIDRS" | tr ',' ' ' | awk '{ for (i = 1; i <= NF; i++) printf "%s%s", (i > 1 ? ", " : ""), $i }')
pin_elems=$(printf '%s' "$PINNED_IPS" | tr ',' ' ' | awk '{ for (i = 1; i <= NF; i++) printf "%s%s", (i > 1 ? ", " : ""), $i }')
# Built apart: busybox sh ends ${var:+word} at the first "}" in word.
scope_set=""
if [ -n "$scope_elems" ]; then
	scope_set="elements = { $scope_elems }"
fi
excluded_set=""
if [ -n "$excluded_elems" ]; then
	excluded_set="elements = { $excluded_elems }"
fi
pin_set=""
if [ -n "$pin_elems" ]; then
	pin_set="elements = { $pin_elems }"
fi
nft -f - <<NFT
table inet egress {
	set scope4 { type ipv4_addr; flags interval; auto-merge; $scope_set }
	set excluded4 { type ipv4_addr; flags interval; auto-merge; $excluded_set }
	set pinned4 { type ipv4_addr; flags interval; auto-merge; $pin_set }
	set dns4 { type ipv4_addr; flags timeout; timeout 2h; }
	set denied4 { type ipv4_addr; flags dynamic, timeout; timeout 2h; size 4096; }
	set private4 { type ipv4_addr; flags interval; elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3 } }
	chain input {
		type filter hook input priority 0; policy drop;
		iif lo accept
		ct state established,related accept
		iifname "$int_if" meta l4proto { tcp, udp } th dport 53 accept
		$proxy_input
	}
	chain forward {
		type filter hook forward priority 0; policy drop;
		ct state established,related accept
		meta nfproto ipv6 drop
		iifname "$int_if" ip daddr @excluded4 update @denied4 { ip daddr } counter drop
		iifname "$int_if" ip daddr @scope4 accept
		iifname "$int_if" ip daddr @pinned4 accept
		iifname "$int_if" ip daddr @private4 update @denied4 { ip daddr } counter drop
		iifname "$int_if" ip daddr @dns4 accept
		iifname "$int_if" update @denied4 { ip daddr } counter drop
	}
	chain postrouting {
		type nat hook postrouting priority 100;
		oifname "$out_if" masquerade
	}
	$capture_chains
}
NFT

conf=/run/egress-dnsmasq.conf
{
	echo "no-resolv"
	echo "no-hosts"
	echo "listen-address=$int_ip"
	echo "bind-interfaces"
	echo "cache-size=0"
	echo "log-queries"
	echo "log-facility=-"
	echo "address=/#/"
	# Scoped names resolve only from their signed pins. Dynamic DNS is reserved
	# for the operator's passive-recon hosts, which are not engagement targets.
	for entry in $(printf '%s' "$DNS_PINS" | tr ';' ' '); do
		[ -n "$entry" ] || continue
		host=${entry%%=*}
		ips=${entry#*=}
		[ -n "$host" ] && [ "$ips" != "$entry" ] && [ -n "$ips" ] || {
			echo "gateway: refusing malformed DNS pin" >&2
			exit 64
		}
		valid_list "$host" '-a-z0-9.'
		valid_list "$ips" '0-9.'
		case "$ips" in ,*|*,|*,,*) echo "gateway: refusing malformed DNS pin IP list" >&2; exit 64 ;; esac
		echo "host-record=$host,$ips"
	done
	for h in $(printf '%s' "$ALLOW_HOSTS" | tr ',' ' '); do
		case ",$OPERATOR_HOSTS," in
			*,"$h",*)
				echo "server=/$h/$upstream"
				echo "nftset=/$h/4#inet#egress#dns4"
				;;
			*) : ;;
		esac
	done
} > "$conf"

echo "gateway: sandbox side $int_if ($int_ip), outbound $out_if; scope [$ALLOW_CIDRS], names [$ALLOW_HOSTS], pinned IPs [$PINNED_IPS]"
if [ "$CAPTURE" = 1 ]; then
	su-exec capture capture-proxy serve -dns "$int_ip" -cidrs "$ALLOW_CIDRS" -hosts "$ALLOW_HOSTS" &
elif [ "$RELAY" = 1 ]; then
	su-exec capture capture-proxy relay -listen :3128 &
fi
exec dnsmasq -k -C "$conf"
