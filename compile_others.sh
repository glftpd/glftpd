cmpl()  {
cd $1
make
cp -f $2 ../bins
cd ..
}

rm -rf bins
mkdir bins
cmpl nuker nuker
cmpl glstrings glstrings.bin
cmpl nuker nuker
cmpl reset reset
cmpl spy gl_spy
cmpl stats stats
cmpl useredit useredit
