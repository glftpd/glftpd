#!/bin/sh
os="$1"

if [ -z $os ]; then
 echo missing OS parameter
 exit
fi

if [ -z $2 ]; then
 echo missing output dir
 exit
fi

if [ -d $2 ]; then
 echo output dir already exists
 exit
fi

cd glftpd-src
if [ "$os" = "lnx" ]; then
 param="$os"
else
 param="$os"
fi
./configure $para $3 $4
make clean
make
if [ $? != 0 ]; then
 exit
fi
cd ..

cd glexternal-v1.0
if [ "$os" = "osx" ]; then
 cp Makefile.osx.in Makefile
else
 cp Makefile.in Makefile
fi

make clean
make
if [ $? != 0 ]; then
 exit
fi
cd ..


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
