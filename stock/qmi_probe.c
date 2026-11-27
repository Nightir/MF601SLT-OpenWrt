/* MF601SLT stock Android QMI read-only diagnostic.
 * Device-specific IDL versions verified from supplied ARM ELF binaries.
 * No NV writes, radio preference changes, or SIM changes.
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <unistd.h>

typedef void *(*service_fn)(int,int,int);
typedef int (*get_any_fn)(void *,void *);
typedef void (*ind_fn)(void *,unsigned,void *,unsigned,void *);
typedef int (*init_fn)(void *,void *,ind_fn,void *,void *,void **);
typedef int (*raw_fn)(void *,unsigned,void *,unsigned,void *,unsigned,unsigned *,unsigned);
typedef int (*release_fn)(void *);

static uint16_t u16(const unsigned char *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1]<<8);
}
static uint64_t u64(const unsigned char *p) {
    uint64_t v=0;
    for(unsigned i=0;i<8;i++) v|=(uint64_t)p[i]<<(8*i);
    return v;
}
static void mask(const char *label, const unsigned char *p) {
    uint64_t v=u64(p);
    printf("%s: 0x%016llX\nBANDS:",label,(unsigned long long)v);
    for(unsigned i=0;i<64;i++) if((v>>i)&1) printf(" B%u",i+1);
    printf("\nB20: %s\n",(v&(1ULL<<19))?"YES":"NO");
}
static int parse(const unsigned char *b,unsigned n,int dms) {
    unsigned off=0, result_seen=0; int success=0;
    const unsigned char *lte=NULL,*ext=NULL; unsigned extlen=0;
    while(off<n) {
        if(n-off<3) {puts("TRUNCATED TLV");return 1;}
        unsigned t=b[off], l=u16(b+off+1); off+=3;
        if(l>n-off) {puts("INVALID TLV LENGTH");return 1;}
        const unsigned char *p=b+off;
        printf("TLV 0x%02X LEN %u:",t,l);
        for(unsigned j=0;j<l;j++) printf(" %02X",p[j]);
        puts("");
        if(t==2&&l==4) {
            result_seen++;
            success=u16(p)==0&&u16(p+2)==0;
            printf("QMI RESULT=%u ERROR=%u\n",u16(p),u16(p+2));
        }
        if(t==(dms?0x10:0x15)&&l==8) lte=p;
        if(dms&&t==0x12){ext=p;extlen=l;}
        off+=l;
    }
    if(result_seen!=1||!success){puts("QMI REQUEST FAILED");return 1;}
    if(lte) mask(dms?"DMS LTE CAPABILITY":"NAS LTE PREFERENCE",lte);
    else puts("LTE MASK TLV NOT RETURNED");
    if(ext&&extlen>=2&&extlen==2+2u*u16(ext)){
        printf("DMS EXTENDED LTE BANDS:");
        for(unsigned i=0;i<u16(ext);i++)printf(" B%u",u16(ext+2+2*i));
        puts("");
    }
    return lte?0:1;
}
static int query(void *svc,get_any_fn any,init_fn init,raw_fn raw,
                 release_fn release,unsigned msg,int dms) {
    /* qmi_service_info is five unsigned words in Qualcomm CCI.
       Extra aligned storage keeps older ABI differences bounded. */
    uint64_t info[32]={0};
    void *client=NULL;
    unsigned char response[8192]={0},empty=0;
    unsigned n=0;
    printf("\n%s (0x%04X)\n",dms?"DMS GET BAND CAPABILITIES":"NAS GET SYSTEM SELECTION PREFERENCE",msg);
    if(!svc){puts("SERVICE OBJECT VERSION MISMATCH");return 1;}
    int rc=any(svc,info);
    printf("GET SERVICE: %d\n",rc);
    if(rc)return 1;
    rc=init(info,svc,NULL,NULL,NULL,&client);
    printf("CLIENT INIT: %d\n",rc);
    if(rc||!client)return 1;
    rc=raw(client,msg,&empty,0,response,sizeof(response),&n,5000);
    printf("TRANSPORT: %d RESPONSE LENGTH: %u\n",rc,n);
    int ret=rc||n>sizeof(response)?1:parse(response,n,dms);
    printf("CLIENT RELEASE: %d\n",release(client));
    return ret;
}
int main(void) {
    setvbuf(stdout,NULL,_IONBF,0);
    alarm(35);
    puts("MF601SLT QMI PROBE v1 - READ ONLY");
    void *services=dlopen("/system/vendor/lib/libqmiservices.so",RTLD_NOW);
    if(!services){printf("LOAD SERVICES: %s\n",dlerror());return 2;}
    void *cci=dlopen("/system/vendor/lib/libqmi_cci.so",RTLD_NOW);
    if(!cci){printf("LOAD CCI: %s\n",dlerror());return 2;}
    service_fn dms=(service_fn)dlsym(services,"dms_get_service_object_internal_v01");
    service_fn nas=(service_fn)dlsym(services,"nas_get_service_object_internal_v01");
    get_any_fn any=(get_any_fn)dlsym(cci,"qmi_client_get_any_service");
    init_fn init=(init_fn)dlsym(cci,"qmi_client_init");
    raw_fn raw=(raw_fn)dlsym(cci,"qmi_client_send_raw_msg_sync");
    release_fn release=(release_fn)dlsym(cci,"qmi_client_release");
    if(!dms||!nas||!any||!init||!raw||!release){puts("MISSING QMI EXPORT");return 2;}
    int a=query(dms(1,0x24,6),any,init,raw,release,0x0045,1);
    int b=query(nas(1,0x72,6),any,init,raw,release,0x0034,0);
    puts("END - no NV writes");
    return a||b;
}
