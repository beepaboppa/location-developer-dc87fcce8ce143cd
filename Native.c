#include "Bridge.h"
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/types.h>
#include <ifaddrs.h>
#include <poll.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <fcntl.h>

int diag_listen(uint16_t *port) {
    int fd=socket(AF_INET6, SOCK_STREAM, 0);
    if(fd<0) return -errno;
    int zero=0,one=1;
    if(setsockopt(fd,IPPROTO_IPV6,IPV6_V6ONLY,&zero,sizeof zero)<0) goto fail;
    setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&one,sizeof one);
    struct sockaddr_in6 a={0}; a.sin6_len=sizeof a; a.sin6_family=AF_INET6; a.sin6_addr=in6addr_any;
    if(bind(fd,(struct sockaddr*)&a,sizeof a)<0 || listen(fd,4)<0) goto fail;
    socklen_t len=sizeof a;
    if(getsockname(fd,(struct sockaddr*)&a,&len)<0) goto fail;
    if(fcntl(fd,F_SETFL, O_NONBLOCK)<0) goto fail;
    *port=ntohs(a.sin6_port); return fd;
fail: {int e=errno; close(fd); return -e;}
}
bool diag_is_local(const struct sockaddr *addr,socklen_t length) {
    if(!addr || length<sizeof(struct sockaddr)) return false;
    struct sockaddr_in mapped={0};
    if(addr->sa_family==AF_INET6 && length>=sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *a=(const struct sockaddr_in6*)addr;
        if(IN6_IS_ADDR_V4MAPPED(&a->sin6_addr)){
            mapped.sin_family=AF_INET; mapped.sin_len=sizeof mapped;
            memcpy(&mapped.sin_addr, &a->sin6_addr.s6_addr[12],4);
            addr=(struct sockaddr*)&mapped; length=sizeof mapped;
        }
    }
    if(addr->sa_family==AF_INET && length<sizeof(struct sockaddr_in)) return false;
    if(addr->sa_family==AF_INET6 && length<sizeof(struct sockaddr_in6)) return false;
    struct ifaddrs *list=NULL; bool local=false;
    if(getifaddrs(&list)!=0) return false;
    for(struct ifaddrs *i=list;i;i=i->ifa_next) {
        if(!i->ifa_addr || i->ifa_addr->sa_family!=addr->sa_family) continue;
        if(addr->sa_family==AF_INET && memcmp(&((struct sockaddr_in*)addr)->sin_addr,&((struct sockaddr_in*)i->ifa_addr)->sin_addr,4)==0) local=true;
        if(addr->sa_family==AF_INET6 && memcmp(&((struct sockaddr_in6*)addr)->sin6_addr,&((struct sockaddr_in6*)i->ifa_addr)->sin6_addr,16)==0) local=true;
        if(local) break;
    }
    freeifaddrs(list); return local;
}
// Wait for at most 500ms. -EAGAIN is an ordinary retry.
int diag_accept(int listener) {
    struct pollfd p={listener,POLLIN,0};
    int rc=poll(&p,1,500);
    if(rc==0) return -EAGAIN;
    if(rc<0) return -errno;
    struct sockaddr_storage peer={0}; socklen_t len=sizeof peer;
    int fd=accept(listener,(struct sockaddr*)&peer,&len);
    if(fd<0) return -errno;
    if(!diag_is_local((struct sockaddr*)&peer,len)) { close(fd); return -EACCES; }
    return fd;
}
