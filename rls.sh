#!/bin/sh
os="$1"

if [ -z $os ]; then
 echo blah
 exit
fi

if [ -z $2 ]; then
 echo blah2
 exit
fi

if [ -d $2 ]; then
 echo already exist
 exit
fi

#if [ $2 = b ]; then
cd glftpd-src
if [ "$os" = "lnx" ]; then
 param="$os --with-gcc gcc-3.4"
else
 param="$os"
fi
./configure $param
make
if [ $? != 0 ]; then
 exit
fi
cd ..

cd glexternal-v1.0
make clean
make
if [ $? != 0 ]; then
 exit
fi
cd ..

#fi

echo compiled ok, packing...
cp -R -p glftpd-LNX_current $2
cp -p glexternal-v1.0/bin/* $2/bin
cp -p glftpd-src/src/glftpd glftpd-src/src/glftpd-full-dynamic $2/bin
cd $2
echo cleaning svn tags
find . -name '.svn' | xargs rm -rf
echo "cleaning *~ files"
find . -name '*~'  | xargs rm
cd ..
echo targz
tar -czf $2.tgz $2
echo $2.tgz is done
