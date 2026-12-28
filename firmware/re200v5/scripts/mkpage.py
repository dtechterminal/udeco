import gzip,os,sys
d=gzip.compress(open(sys.argv[1],'rb').read(),9,mtime=0); open(sys.argv[2],'w').write(','.join(map(str,d))); print('page',len(d),'bytes')
D=os.path.dirname(sys.argv[1]); f=open(os.path.join(D,'font.woff2'),'rb').read(); open(os.path.join(os.path.dirname(sys.argv[2]),'font.inc'),'w').write(','.join(map(str,f)))      # Google Sans, SIL OFL 1.1 (font-OFL.txt)
