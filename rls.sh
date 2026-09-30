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
 exit 1
fi

if [ -z "$2" ]; then
 echo missing output dir
 exit 1
fi

if [ -d "$2" ]; then
 echo output dir already exists
 exit 1
fi

if [ $CROSSCOMP = 0 ]; then
 cd openssl
 ./build_openssl.sh || { echo "Error building openssl"; exit 1; }
 cd ..
 cd zlib-ng
 ./build_zlib-ng.sh || { echo "Error building zlib-ng"; exit 1; }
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

NPROC=$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 2)
MAKE_J="-j$NPROC"

cd glftpd-src

echo deleting tls_dh.h to generate new dhparam for each release
rm -f include/tls_dh.h 

# Generate git_version.h with branch name and commit ID
GIT_BRANCH="${GIT_BRANCH:-$(git rev-parse --abbrev-ref HEAD 2>/dev/null | tr '/' '-' | tr ' ' '_')}"
GIT_COMMIT="${GIT_COMMIT:-$(git rev-parse --short HEAD 2>/dev/null)}"

if [ -n "$GIT_BRANCH" ] || [ -n "$GIT_COMMIT" ]; then
  echo "Generating git_version.h (branch: ${GIT_BRANCH}, commit: ${GIT_COMMIT})..."
  echo "#ifndef GIT_VERSION_H" > include/git_version.h
  echo "#define GIT_VERSION_H" >> include/git_version.h
  [ -n "$GIT_BRANCH" ] && echo "#define GIT_BRANCH \"$GIT_BRANCH\"" >> include/git_version.h
  [ -n "$GIT_COMMIT" ] && echo "#define GIT_COMMIT \"$GIT_COMMIT\"" >> include/git_version.h
  echo "#endif" >> include/git_version.h
fi

./configure $os $3 $4 $5 $6 $CCPAR
if [ $? != 0 ]; then
 echo error configuring build
 exit 1
fi

$MAKE clean || { echo "make clean failed"; exit 1; }
$MAKE $MAKE_J || { echo "glftpd build failed"; exit 1; }

cd ..

cd glexternal-v1.0
mkdir -p bin
$MAKE clean 2>/dev/null
$MAKE $MAKE_J
buildres=$?

#normally this would fail too but if crosscomp we accept it
if [ $CROSSCOMP = 1 ]; then
 #and copy glstrings over
 if [ ! -f ../glstrings.bin ]; then
  echo missing glstrings.bin
  cp ../glstrings.bin bin
  exit 1
 fi
 cp ../glstrings.bin bin
else
 if [ $buildres != 0 ]; then
  echo "glexternal build failed"
  exit 1
 fi
fi

cd ..

# Verify critical binaries were created before packaging
if [ ! -f glftpd-src/src/glftpd ]; then
 echo "Error: glftpd-src/src/glftpd binary was not built!"
 exit 1
fi

if [ $CROSSCOMP = 0 ]; then
 if [ ! -f openssl/openssl_bins/bin/openssl ]; then
  echo "Error: openssl/openssl_bins/bin/openssl binary was not built!"
  exit 1
 fi
fi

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

if [ ! -f "$2/bin/glftpd" ]; then
 echo "Error: $2/bin/glftpd was not copied!"
 exit 1
fi

cd $2
echo cleaning svn tags
find . -name '.git*' | xargs rm -rf 2>/dev/null
echo "cleaning *~ files"
find . -name '*~'  | xargs rm 2>/dev/null
cd ..
echo targz
tar -czf $2.tgz $2 || { echo "tar failed"; exit 1; }
echo $2.tgz is done

