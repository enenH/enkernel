"""Compile production file-read operations with instrumented kernel boundaries."""
import argparse,pathlib,re,subprocess,tempfile
p=argparse.ArgumentParser();p.add_argument('--compiler',default='gcc');a=p.parse_args()
r=pathlib.Path(__file__).resolve().parents[1]
s=(r/'file_io.c').read_text(encoding='utf-8');abi=(r/'abi.h').read_text(encoding='utf-8')
abi='\n'.join(line for line in abi.splitlines() if not line.startswith('#include'))
start=s.index('static bool valid_leaf_name');end=s.index('static long copy_result_to_user')
part=s[start:end]
part+=s[s.index('static void clear_read_output'):s.index('long dfm_file_write')]
with tempfile.TemporaryDirectory(prefix='dfm-file-read-') as tmp:
 t=pathlib.Path(tmp);(t/'file_read_under_test.h').write_text(abi+'\n'+part,encoding='utf-8')
 for opt in ['-O0','-O2']:
  binary=t/('check'+opt+'.exe');subprocess.run([a.compiler,'-std=gnu11',opt,'-Wall','-Wextra','-Werror','-I',str(t),str(r/'tests/file_read_host.c'),'-o',str(binary)],check=True);subprocess.run([str(binary)],check=True)
  print('DFM_FILE_READ_HOST_PASS',opt,flush=True)
