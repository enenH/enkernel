/* The functions under test are extracted from production file_io.c. */
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint64_t u64;
#define loff_t int64_t
#define ssize_t intptr_t
#define u64_to_user_ptr(v) ((void *)(uintptr_t)(v))
#define __user
#define GFP_KERNEL 0
#define PAGE_SIZE 4096
#define PAGE_SHIFT 12
typedef unsigned long pgoff_t;
#define O_RDONLY 0
#define O_WRONLY 1
#define O_ACCMODE 3
#define O_NOFOLLOW 0x20000
#define O_NOATIME 0x40000
#define O_NONBLOCK 0x800
#define O_CLOEXEC 0x80000
#define __FMODE_NONOTIFY 0x4000000
#define FMODE_READ 1
#define FMODE_PREAD 2
#define FMODE_LSEEK 4
#define FMODE_RANDOM 0x1000
#define POSIX_FADV_DONTNEED 4
#define MAY_WRITE 2
#define LOOKUP_FOLLOW 1
#define DFM_FILE_PREFIX "/data/adb/"
#define IS_APPEND(n) 0
#define IS_IMMUTABLE(n) 0
#define S_ISREG(m) (((m)&0170000)==0100000)
#define S_ISLNK(m) (((m)&0170000)==0120000)
#define KERNEL_VERSION(a,b,c) (((a)<<16)|((b)<<8)|(c))
#define LINUX_VERSION_CODE KERNEL_VERSION(6,12,0)
#define ERR_PTR(e) ((void *)(intptr_t)(e))
#define IS_ERR(p) ((uintptr_t)(p)>=(uintptr_t)-4095)
#define PTR_ERR(p) ((long)(intptr_t)(p))
#define min_t(t,a,b) ((t)(a)<(t)(b)?(t)(a):(t)(b))
struct cred { int id; };
struct super_block {unsigned s_dev;loff_t s_maxbytes;};
struct list_head { struct list_head *next, *prev; };
struct file_lock_context { struct list_head flc_lease; };
#define smp_load_acquire(p) (*(p))
static bool list_empty_careful(const struct list_head *h){return h->next==h&&h->prev==h;}
struct address_space {int i_pages;};
struct inode {unsigned i_mode;u64 i_ino;loff_t size;struct super_block *i_sb;struct file_lock_context *i_flctx;};
struct path {struct inode *dentry;void *mnt;};
struct file {unsigned f_mode,f_flags;loff_t f_pos;int f_pos_lock;struct path f_path;struct address_space *f_mapping;};
static struct address_space mapping_state;
static struct cred proxy={2},caller={1};
static struct cred *g_file_cred=&proxy;
static const struct cred *active=&caller;
static struct super_block sb={5,INT64_MAX};
static struct inode node={0100600,20,10000,&sb,NULL};
static struct file original={FMODE_READ|FMODE_PREAD|FMODE_LSEEK,0,7,0,{&node,NULL},&mapping_state},opened;
static int refs,opens,closes,reads,allocs,permissions,lookup_error,open_error,read_error,interrupt_now,fail_alloc,invalidations,cached_page;
static void rcu_read_lock(void){}
static void rcu_read_unlock(void){}
static void *xa_load(int *xa, pgoff_t index){(void)xa;(void)index;return cached_page?(void*)1:NULL;}
static int vfs_fadvise(struct file *f,loff_t offset,loff_t len,int advice){assert(f==&opened&&offset>=0&&len==PAGE_SIZE&&advice==POSIX_FADV_DONTNEED);++invalidations;return 0;}
static size_t alloc_size;
static void *fail_output;
static struct inode *file_inode(struct file *f){return f->f_path.dentry;}
static struct inode *d_inode(struct inode *d){return d;}
static loff_t i_size_read(struct inode *n){return n->size;}
static u64 new_encode_dev(unsigned d){return d;}
static void mutex_lock(int *p){assert(!*p);*p=1;}
static void mutex_unlock(int *p){assert(*p);*p=0;}
static void *memchr_inv(const void *p,int c,size_t n){const unsigned char *b=p;while(n--)if(*b++!=c)return (void*)b;return NULL;}
static bool access_ok(void *p,u64 size){return (uintptr_t)p>=4096 && size<=UINTPTR_MAX-(uintptr_t)p;}
static int copy_from_user(void *d,const void *s,size_t n){memcpy(d,s,n);return 0;}
static int copy_to_user(void *d,const void *s,size_t n){if(d==fail_output)return 1;memcpy(d,s,n);return 0;}
static void *kmalloc(size_t n,int flags){(void)flags;assert(n==PAGE_SIZE);if(fail_alloc)return NULL;++allocs;alloc_size=n;return malloc(n);}
static void kfree(void *p){if(p){--allocs;free(p);}}
static const struct cred *override_creds(const struct cred *c){assert(active==&caller&&c==&proxy);active=c;return &caller;}
static void revert_creds(const struct cred *c){assert(active==&proxy&&c==&caller);active=c;}
static const struct cred *current_cred(void){return active;}
static void *mnt_idmap(void *m){return m;}
static int inode_permission(void *m,struct inode *n,int mask){(void)m;(void)n;(void)mask;++permissions;return -EACCES;}
static int kern_path(const char *name,int flags,struct path *p){assert(name[0]=='/'&&flags==LOOKUP_FOLLOW);p->dentry=&node;p->mnt=NULL;return 0;}
static void path_put(struct path *p){(void)p;}
static struct file *dentry_open(const struct path *p,int flags,const struct cred *c){
 assert(active==&proxy&&c==&proxy&&(flags&__FMODE_NONOTIFY));++opens;
 if(open_error)return ERR_PTR(-open_error);
 opened=(struct file){FMODE_READ|FMODE_PREAD|FMODE_LSEEK,(unsigned)flags,0,0,*p,&mapping_state};return &opened;
}
static int filp_close(struct file *f,void *unused){assert(f==&opened);(void)unused;++closes;return 0;}
static struct file *target_file(int pid,unsigned fd){assert(pid==123);if(lookup_error)return ERR_PTR(-lookup_error);if(fd!=7)return ERR_PTR(-EBADF);++refs;return &original;}
static void fput(struct file *f){assert(f==&original&&refs==1);--refs;}
#define current NULL
static int signal_pending(void *p){(void)p;return interrupt_now;}
static void cond_resched(void){}
static ssize_t kernel_read(struct file *f,void *buf,size_t n,loff_t *pos){
 assert(f==&opened&&(f->f_flags&__FMODE_NONOTIFY)&&(f->f_flags&O_NOATIME)&&(f->f_mode&FMODE_RANDOM)&&active==&proxy&&n<=PAGE_SIZE&&original.f_pos==7);++reads;
 if(read_error)return -read_error;
 if(*pos>=node.size)return 0;
 if(n>(size_t)(node.size-*pos))n=(size_t)(node.size-*pos);
 memset(buf,'a'+(*pos%26),n);*pos+=n;return (ssize_t)n;
}
#include "file_read_under_test.h"
static unsigned char bytes[6*1024*1024];
static struct dfm_file_io_req request(unsigned flags){struct dfm_file_io_req r={0};r.abi_version=DFM_FILE_IO_ABI_VERSION;r.flags=flags;if(flags&DFM_FILE_READ_SOURCE_FD){r.pid=123;r.target_fd=7;}else strcpy(r.path,"/arbitrary/deep/path");return r;}
static void clean(void){assert(refs==0&&allocs==0&&active==&caller&&original.f_pos==7);}
int main(void){
 struct dfm_file_io_req r=request(DFM_FILE_READ_SOURCE_FD|DFM_FILE_READ_INFO);
 assert(dfm_file_read(&r)==0&&!r.out_errno&&r.out_position==7&&r.out_inode==20&&r.out_max_offset==INT64_MAX&&opens==0);clean();
 for(int mode=0;mode<2;++mode){
  r=request(mode?DFM_FILE_READ_SOURCE_FD:0);r.buf=(uintptr_t)bytes;r.size=sizeof(bytes);
  node.size=sizeof(bytes);assert(dfm_file_read(&r)==0&&!r.out_errno&&r.out_size==sizeof(bytes)&&alloc_size==PAGE_SIZE);clean();
 }
 assert(permissions==0&&opens==closes);
 node.i_mode=0020600;original.f_mode=0; /* no type or original-fd access whitelist */
 r=request(DFM_FILE_READ_SOURCE_FD);r.buf=(uintptr_t)bytes;r.size=5;
 assert(dfm_file_read(&r)==0&&!r.out_errno&&r.out_size==5);clean();node.i_mode=0100600;original.f_mode=7;
 read_error=EIO;memset(bytes,0,sizeof(bytes));assert(dfm_file_read(&r)==0&&r.out_errno==EIO&&!r.out_size&&!r.out_inode);clean();read_error=0;
 open_error=EOPNOTSUPP;assert(dfm_file_read(&r)==0&&r.out_errno==EOPNOTSUPP&&!r.out_size);clean();open_error=0;
 lookup_error=ESRCH;assert(dfm_file_read(&r)==-ESRCH&&!r.out_size);lookup_error=0;clean();
 r.target_fd=8;assert(dfm_file_read(&r)==0&&r.out_errno==EBADF);r.target_fd=7;clean();
 interrupt_now=1;assert(dfm_file_read(&r)==-EINTR&&!r.out_size);interrupt_now=0;clean();
 fail_alloc=1;assert(dfm_file_read(&r)==-ENOMEM&&!r.out_size);fail_alloc=0;clean();
 fail_output=bytes;assert(dfm_file_read(&r)==-EFAULT&&!r.out_size);fail_output=NULL;clean();
 r.abi_version=1;assert(dfm_file_read(&r)==-EINVAL);r.abi_version=2;
 r.offset=INT64_MAX;assert(dfm_file_read(&r)==-EOVERFLOW);r.offset=0;
 r.flags|=1;assert(dfm_file_read(&r)==-EINVAL);r.flags=DFM_FILE_READ_SOURCE_FD;
 r.path[255]=1;assert(dfm_file_read(&r)==-EINVAL);r.path[255]=0;
 r=request(0);strcpy(r.path,"relative");assert(dfm_file_read(&r)==-EINVAL);
 r=request(0);r.flags=DFM_FILE_READ_INFO;assert(dfm_file_read(&r)==0&&!r.out_errno&&!r.out_size);clean();
 node.size=0;r=request(0);r.buf=(uintptr_t)bytes;r.size=1;assert(dfm_file_read(&r)==0&&!r.out_errno&&!r.out_size);clean();
 assert(permissions==0&&invalidations>0);
 /* Unaligned 8192-byte read across 3 cold pages must evict each page exactly once (3 total). */
 invalidations=0;cached_page=0;node.size=20000;r=request(DFM_FILE_READ_SOURCE_FD);r.offset=2048;r.buf=(uintptr_t)bytes;r.size=8192;
 assert(dfm_file_read(&r)==0&&!r.out_errno&&r.out_size==8192&&invalidations==3);clean();
 /* Active file lease must be rejected before dentry_open runs. */
 {
  struct list_head dummy={NULL,NULL};
  struct file_lock_context fl={{&dummy,&dummy}};
  int before_opens=opens;
  node.i_flctx=&fl;
  r=request(DFM_FILE_READ_SOURCE_FD);r.buf=(uintptr_t)bytes;r.size=16;
  assert(dfm_file_read(&r)==0&&r.out_errno==EWOULDBLOCK&&opens==before_opens);clean();
  node.i_flctx=NULL;
 }
 invalidations=0;cached_page=1;node.size=10000;r=request(DFM_FILE_READ_SOURCE_FD);r.buf=(uintptr_t)bytes;r.size=16;
 assert(dfm_file_read(&r)==0&&!r.out_errno&&r.out_size==16&&invalidations==0);clean();cached_page=0;
 puts("PASS: production NONOTIFY opens, arbitrary paths/types, >4MiB streaming, metadata, no prechecks, errors/signals and cleanup");
 return 0;
}
