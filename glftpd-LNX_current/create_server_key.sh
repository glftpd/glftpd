#!/bin/sh
keysize=4096
days=9000
eccurve=secp384r1

echo "create_server_key.sh v1.2 by Slask&HoE"
if [ -z "$1" ] || [ "$1" = "-h" ] || [ "$1" = "--help" ] ; then
	echo "Usage: $0 [type] <info>"
	echo "info - can be any word, and it should inform the client"
	echo "       about the server he is logging in (for example servername)"
	echo "type - ecdsa (default), rsa, ml-dsa-87, slh-dsa-sha2-256s, or all"
	echo "       If only <info> is given, an ECDSA (secp384r1) cert is created."
	echo "       Type 'all' creates all missing supported types."
	echo "       Existing keys prompt before overwrite."
	echo "Supported post-quantum certificate profiles: ml-dsa-87 and slh-dsa-sha2-256s"
	echo "certificate is for $days days and is self-signed"
	echo "Note: ML-KEM is a TLS key-exchange group, not a certificate algorithm."
	exit 1
fi

if [ -n "$OPENSSLBIN" ] && [ -f "$OPENSSLBIN" ]; then
 opensslbin="$OPENSSLBIN"
elif [ -n "$OPENSSLDIR" ] && [ -f "$OPENSSLDIR/bin/openssl" ]; then
 opensslbin="$OPENSSLDIR/bin/openssl"
elif [ -n "$OPENSSLDIR" ] && [ -f "$OPENSSLDIR/openssl" ]; then
 opensslbin="$OPENSSLDIR/openssl"
elif [ -n "$OPENSSLDIR" ] && [ -f "$OPENSSLDIR/openssl.exe" ]; then
 opensslbin="$OPENSSLDIR/openssl.exe"
elif [ -n "$OPENSSLDIR" ] && [ -f "$OPENSSLDIR/bin/openssl.exe" ]; then
 opensslbin="$OPENSSLDIR/bin/openssl.exe"
elif [ -x "./bin/openssl" ]; then
 opensslbin="./bin/openssl"
elif [ -x "/glftpd/bin/openssl" ]; then
 opensslbin="/glftpd/bin/openssl"
fi

if [ -z "$opensslbin" ]; then
 opensslbin=`which openssl 2>/dev/null`
 if [ -z "$opensslbin" ] && command -v openssl >/dev/null 2>&1; then
  opensslbin=`command -v openssl`
 fi
fi

ssldirs="$OPENSSLDIR /usr /usr/local /usr/local/openssl /usr/lib/openssl /usr/local/ssl /usr/ssl
         /usr/share /usr/lib /usr/lib/ssl /usr/pkg /opt /opt/ssl"

if [ -z "$opensslbin" ]; then
 for x in `echo $ssldirs`; do
  if [ -f "$x/bin/openssl" ]; then
    opensslbin="$x/bin/openssl"
  fi
 done
 if [ -z "$opensslbin" ]; then
  echo "Sorry openssl binary not found !"
  exit 1
 fi
fi

if [ -z "$2" ] ; then
	case "$1" in
		rsa|ecdsa|all|--all|ml-dsa-87|mldsa87|slh-dsa-sha2-256s|slhdsa_sha2_256s|slhdsa-sha2-256s)
			echo "Missing <info> argument for type '$1'."
			echo "Usage: $0 [type] <info>"
			exit 1
			;;
		ml-kem*|mlkem*)
			echo "ML-KEM is a TLS key-exchange group/KEM, not a certificate signature algorithm."
			echo "Configure it with TLS_GROUPS (for example SecP384r1MLKEM1024 or MLKEM1024)."
			exit 1
			;;
	esac
	type="ecdsa"
	servbase="$1"
else
	type="$1"
	servbase="$2"
fi

case "$type" in
	rsa|ecdsa|all|--all) ;;
	ml-dsa-87|mldsa87) type="ml-dsa-87" ;;
	slh-dsa-sha2-256s|slhdsa_sha2_256s|slhdsa-sha2-256s) type="slh-dsa-sha2-256s" ;;
	ml-kem*|mlkem*)
		echo "ML-KEM is a TLS key-exchange group/KEM, not a certificate signature algorithm."
		echo "Configure it with TLS_GROUPS (for example SecP384r1MLKEM1024 or MLKEM1024)."
		exit 1
		;;
	*)
		echo "unknown cert type"
		exit 1
		;;
esac

generate_key() {
	keytype="$1"
	base="ftpd-$keytype"
	alg=""
	umask 077

	case "$keytype" in
		rsa)
			"$opensslbin" genrsa -out "$base.key" "$keysize" || return 2
			;;
		ecdsa)
			if ! "$opensslbin" ecparam -out "$base.key" -name "$eccurve" -genkey; then
				echo "generating of ecparam failed. Maybe your openssl version is too old. try to generate DSA cert instead."
				return 2
			fi
			;;
		ml-dsa-87)
			alg="ML-DSA-87"
			;;
		slh-dsa-sha2-256s)
			alg="SLH-DSA-SHA2-256s"
			;;
	esac

	if [ -n "$alg" ]; then
		if ! "$opensslbin" genpkey -algorithm "$alg" -out "$base.key"; then
			echo "Failed to generate $alg key. This requires OpenSSL 4.1.1 or newer with the default provider."
			return 2
		fi
	fi

	cat > "$base.cnf" << EOF
[req]
distinguished_name = req_distinguished_name
prompt = no

[req_distinguished_name]
CN = $servbase
EOF
	if ! "$opensslbin" req -new -x509 -days "$days" -config "$base.cnf" -key "$base.key" -out "$base.crt"; then
		echo "Failed to create self-signed certificate for $keytype."
		rm -f "$base.key" "$base.crt" "$base.cnf"
		return 2
	fi

	if ! cat "$base.key" "$base.crt" > "$base.pem"; then
		echo "Failed to write $base.pem."
		rm -f "$base.key" "$base.crt" "$base.cnf"
		return 2
	fi

	chmod 600 "$base.pem" 2>/dev/null || true
	rm -f "$base.key" "$base.crt" "$base.cnf" "$base.dh" "$base.dsaparam"
	echo "$base.pem created."
	return 0
}

process_key() {
	keytype="$1"
	base="ftpd-$keytype"

	if [ -e "$base.pem" ]; then
		printf "%s already exists. Overwrite? [y/N]: " "$base.pem"
		answer=""
		read answer || answer=""
		case "$answer" in
			y|Y|yes|YES|Yes) ;;
			*)
				echo "Keeping existing $base.pem."
				return 0
				;;
		esac
	fi

	generate_key "$keytype"
}

if [ "$type" = "all" ] || [ "$type" = "--all" ]; then
	for keytype in ecdsa rsa ml-dsa-87 slh-dsa-sha2-256s; do
		process_key "$keytype" || exit $?
	done
else
	process_key "$type" || exit $?
fi

echo
echo "Copy the created .pem file(s) to some safe place and tell glftpd where to find them with the CERT_FILE, MLDSA_CERT_FILE, and/or SLHDSA_CERT_FILE glftpd.conf options."
