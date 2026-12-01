#include <dfm/driver.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
static void require(bool ok,const char* message){if(!ok){std::fprintf(stderr,"FAIL: %s errno=%d\n",message,errno);std::exit(1);}}
static void success(dfm_file_io_req& r){require(dfm::read_file(r)==0&&!r.out_errno,"read-file success");}
static dfm_file_io_req fd_request(int fd,bool info=false){dfm_file_io_req r{};r.flags=DFM_FILE_READ_SOURCE_FD|(info?DFM_FILE_READ_INFO:0);r.pid=getpid();r.target_fd=fd;return r;}
static void no_events(int watch){char events[4096];usleep(30000);errno=0;require(read(watch,events,sizeof(events))==-1&&errno==EAGAIN,"no fsnotify OPEN/ACCESS/CLOSE from driver read");}
int main(){
 if(!dfm::init()){std::puts("SKIP: driver unavailable");return 77;}
 dfm_capabilities_req caps{};caps.abi_version=DFM_CAPABILITIES_ABI_VERSION;
 if(ioctl(dfm::native_handle(),MEM_IOC_CAPABILITIES,&caps)||!(caps.out_features&DFM_CAP_FILE_READ_V2)){std::puts("SKIP: file-read v2 unavailable");return 77;}
 const std::string path="/data/local/tmp/dfm-file-read-"+std::to_string(getpid());
 int fd=open(path.c_str(),O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600);require(fd>=0,"create fixture outside /data/adb");
 std::vector<unsigned char> input(5*1024*1024+3,0x5a),output(input.size());
 require(write(fd,input.data(),input.size())==ssize_t(input.size())&&lseek(fd,7,SEEK_SET)==7,"seed fixture");
 int watch=inotify_init1(IN_NONBLOCK|IN_CLOEXEC);require(watch>=0&&inotify_add_watch(watch,path.c_str(),IN_OPEN|IN_ACCESS|IN_CLOSE)>=0,"watch fixture");
 dfm_file_io_req r{};std::snprintf(r.path,sizeof(r.path),"%s",path.c_str());r.buf=reinterpret_cast<uint64_t>(output.data());r.size=output.size();success(r);
 require(r.out_size==input.size()&&input==output,"arbitrary-path read above old ceiling");no_events(watch);
 r=fd_request(fd);r.buf=reinterpret_cast<uint64_t>(output.data());r.size=output.size();success(r);
 require(r.out_size==input.size()&&input==output&&lseek(fd,0,SEEK_CUR)==7,"FD source, unchanged target cursor");no_events(watch);
 auto info=fd_request(fd,true);success(info);require(info.out_position==7&&info.out_file_size==input.size(),"metadata only");no_events(watch);
 close(watch);
 require(unlink(path.c_str())==0,"unlink original");
 int replacement=open(path.c_str(),O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC,0600);require(replacement>=0&&write(replacement,"bad",3)==3,"replace pathname");close(replacement);
 r=fd_request(fd);r.buf=reinterpret_cast<uint64_t>(output.data());r.size=3;success(r);require(r.out_size==3&&output[0]==0x5a&&r.out_inode==info.out_inode,"pinned path survives unlink/name replacement");
 r.offset=input.size();success(r);require(r.out_size==0,"EOF");
 r.size=1;r.offset=INT64_MAX;require(dfm::read_file(r)==-EOVERFLOW,"offset overflow");
 r=fd_request(INT32_MAX,true);require(dfm::read_file(r)==0&&r.out_errno==EBADF,"bad descriptor");
 unsigned char old_request[120]{};errno=0;
 require(ioctl(dfm::native_handle(),_IOC(_IOC_READ|_IOC_WRITE,'D',45,sizeof(old_request)),old_request)==-1&&errno==ENOTTY,"retired ioctl rejected");
 close(fd);unlink(path.c_str());dfm::close();std::puts("PASS: file-read v2 arbitrary path, >4MiB, NONOTIFY, FD pinning, cursor, errors and retired ioctl");return 0;
}
