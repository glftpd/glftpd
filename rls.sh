#!/bin/sh

CROSSCOMP=0
CCPAR=""

if [ "$1" = "cc" ]; then
 CROSSCOMP=1
 CCPAR="--with-crosscomp"
 shift
fi

os="$1"

if [ -z "$os" ]; then
 echo missing OS parameter
 exit
fi

if [ -z "$2" ]; then
 echo missing output dir
 exit
fi

if [ -d "$2" ]; then
 echo output dir already exists
 exit
fi

if [ $CROSSCOMP = 0 ]; then
cd openssl
./build_openssl.sh
cd ..
cd zlib-ng
./build_zlib-ng.sh
cd ..
fi

if [ -z "$MAKE" ]; then
 if [ ! -z `which gmake` ]; then
  MAKE=gmake
 else
  MAKE=make
 fi
 export MAKE=$MAKE
fi
echo MAKE=$MAKE

cd glftpd-src

echo deleting tls_dh.h to generate new dhparam for each release
rm -f include/tls_dh.h 



./configure $os $3 $4 $5 $6 $CCPAR
if [ $? != 0 ]; then
 echo error configuring build
 exit 1
fi

$MAKE clean
$MAKE

if [ $? != 0 ]; then
 echo error
 exit
fi
cd ..

cd glexternal-v1.0
$MAKE clean 2>/dev/null
$MAKE
buildres=$?

#normally this would fail too but if crosscomp we accept it
if [ $CROSSCOMP = 1 ]; then
 #and copy glstrings over
 if [ ! -f ../glstrings.bin ]; then
  echo missing glstrings.bin
  cp ../glstrings.bin bin
  exit
 fi
 cp ../glstrings.bin bin
else
 if [ $buildres != 0 ]; then
  exit
 fi
fi

cd ..


echo compiled ok, packing...
cp -R -p glftpd-LNX_current $2
cp -p glexternal-v1.0/bin/* $2/bin

if [ -f glftpd-src/src/glftpd-full-dynamic ]; then
    cp -p glftpd-src/src/glftpd-full-dynamic $2/bin
fi

if [ -f glftpd-src/src/glftpd-full-static ]; then
    cp -p glftpd-src/src/glftpd-full-static $2/bin
fi

if [ -f openssl/openssl_bins/bin/openssl ]; then
    cp -p openssl/openssl_bins/bin/openssl $2/bin
fi


cp -p glftpd-src/src/glftpd $2/bin
cd $2
echo cleaning svn tags
find . -name '.git*' | xargs rm -rf 2>/dev/null
echo "cleaning *~ files"
find . -name '*~'  | xargs rm 2>/dev/null
cd ..
echo targz
tar -czf $2.tgz $2
echo $2.tgz is done
