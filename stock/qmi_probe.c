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
static int parse(const unsigned char *b,unsigned n,int dms,unsigned msg) {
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
        if(!dms&&msg==0x0021&&t==0x10&&l>=2) {
            unsigned count=u16(p), pos=2;
            for(unsigned i=0;i<count;i++) {
                if(l-pos<6) {puts("TRUNCATED NETWORK ENTRY");break;}
                unsigned st=p[pos+4], sl=p[pos+5];
                if(l-pos-6<sl) {puts("TRUNCATED NETWORK NAME");break;}
                printf("PLMN=%03u-%02u STATUS=0x%02X %s %s %s NAME=%.*s\n",
                       u16(p+pos),u16(p+pos+2),st,
                       st&2?"AVAILABLE":"",st&16?"FORBIDDEN":"",
                       st&32?"NOT_FORBIDDEN":"",(int)sl,(const char *)(p+pos+6));
                pos+=6+sl;
            }
        }
        if(!dms&&msg==0x0021&&t==0x11&&l>=2&&l==2u+5u*u16(p)) {
            for(unsigned i=0;i<u16(p);i++) {
                const unsigned char *e=p+2+5*i;
                printf("PLMN=%03u-%02u RADIO=%u\n",u16(e),u16(e+2),e[4]);
            }
        }
        if(!dms&&msg==0x0034&&t==0x16&&l==1)
            printf("NETWORK SELECTION=%s\n",p[0]==0?"AUTO":p[0]==1?"MANUAL":"UNKNOWN");
        if(!dms&&msg==0x0034&&t==0x1B&&l==5)
            printf("MANUAL PLMN=%03u-%02u\n",u16(p),u16(p+2));
        if(!dms&&msg==0x004D&&t==0x19&&l==29) {
            if(p[6]) printf("LTE NETWORK FORBIDDEN=%u\n",p[7]);
            if(p[16]) printf("LTE REGISTRATION REJECT DOMAIN=%u CAUSE=%u\n",p[17],p[18]);
            else puts("LTE REGISTRATION REJECT CAUSE NOT AVAILABLE");
            if(p[19]) printf("LTE PLMN=%.3s-%.2s\n",(const char *)(p+20),(const char *)(p+23));
        }
        if(!dms&&msg==0x0034&&t==0x11&&l==2)
            printf("RAT MODE MASK=0x%04X\n",u16(p));
        if((dms||msg==0x0034)&&t==(dms?0x10:0x15)&&l==8) lte=p;
        if(!dms&&msg==0x0024&&t==1&&l>=5&&l==5u+p[4]) {
            printf("REGISTRATION=%u CS_ATTACH=%u PS_ATTACH=%u NETWORK_TYPE=%u\n",p[0],p[1],p[2],p[3]);
            printf("RADIO INTERFACES:");
            for(unsigned i=0;i<p[4];i++) printf(" %u",p[5+i]);
            puts("");
        }
        if(!dms&&msg==0x0031&&t==1&&l>=1&&l==1u+5u*p[0]) {
            for(unsigned i=0;i<p[0];i++) {
                const unsigned char *e=p+1+5*i;
                printf("RF RADIO=%u BAND_CLASS=%u CHANNEL=%u\n",e[0],u16(e+1),u16(e+3));
            }
        }
        if(!dms&&msg==0x004F&&t==0x14&&l==6) {
            printf("LTE RSSI=%d dBm RSRQ=%d dB RSRP=%d dBm SNR=%.1f dB\n",
                   (int)(int8_t)p[0],(int)(int8_t)p[1],(int)(int16_t)u16(p+2),
                   (double)(int16_t)u16(p+4)/10.0);
        }
        if(dms&&t==0x12){ext=p;extlen=l;}
        off+=l;
    }
    if(result_seen!=1||!success){puts("QMI REQUEST FAILED");return 1;}
    if(!dms&&msg!=0x0034) return 0;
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
                 release_fn release,unsigned msg,int dms,const char *name,unsigned char *request,unsigned request_len,unsigned timeout) {
    /* qmi_service_info is five unsigned words in Qualcomm CCI.
       Extra aligned storage keeps older ABI differences bounded. */
    uint64_t info[32]={0};
    void *client=NULL;
    unsigned char response[8192]={0},empty=0;
    unsigned n=0;
    printf("\n%s (0x%04X)\n",name,msg);
    if(!svc){puts("SERVICE OBJECT VERSION MISMATCH");return 1;}
    int rc=any(svc,info);
    printf("GET SERVICE: %d\n",rc);
    if(rc)return 1;
    rc=init(info,svc,NULL,NULL,NULL,&client);
    printf("CLIENT INIT: %d\n",rc);
    if(rc||!client)return 1;
    rc=raw(client,msg,request_len?request:&empty,request_len,response,sizeof(response),&n,timeout);
    printf("TRANSPORT: %d RESPONSE LENGTH: %u\n",rc,n);
    int ret=rc||n>sizeof(response)?1:parse(response,n,dms,msg);
    printf("CLIENT RELEASE: %d\n",release(client));
    return ret;
}
int main(int argc,char **argv) {
    setvbuf(stdout,NULL,_IONBF,0);
    alarm(240);
    puts("MF601SLT QMI PROBE v4 - DEFAULT READ ONLY");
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
    void *ns=nas(1,0x72,6);
    if(argc>2) {puts("Usage: qmi_probe [--scan | --scan-lte | --lte-temporary | --restore-3g4g | --select-win | --select-volna | --auto-network]");return 2;}
    if(argc==2) {
        if(!strcmp(argv[1],"--scan")||!strcmp(argv[1],"--scan-lte")) {
            unsigned char req[]={0x10,1,0,4};
            unsigned len=!strcmp(argv[1],"--scan-lte")?sizeof(req):0;
            puts("Network scan may temporarily interrupt service; no preference changes.");
            return query(ns,any,init,raw,release,0x0021,0,"NAS NETWORK SCAN",req,len,180000);
        }
        if(!strcmp(argv[1],"--select-win")||!strcmp(argv[1],"--select-volna")||!strcmp(argv[1],"--auto-network")) {
            unsigned char req[]={0x16,5,0,1,250,0,32,0,0x17,1,0,0};
            if(!strcmp(argv[1],"--select-volna")) req[6]=60;
            if(!strcmp(argv[1],"--auto-network")) {req[3]=0;req[4]=0;req[6]=0;}
            puts("Temporary network preference only. Operator authorization is unchanged.");
            int rc=query(ns,any,init,raw,release,0x0033,0,"NAS SET NETWORK PREFERENCE",req,sizeof(req),30000);
            if(rc)return rc;
            return query(ns,any,init,raw,release,0x0034,0,"NAS VERIFY NETWORK PREFERENCE",NULL,0,5000);
        }
        if(!strcmp(argv[1],"--lte-temporary")||!strcmp(argv[1],"--restore-3g4g")) {
            unsigned char req[]={0x11,2,0,0x10,0,0x17,1,0,0};
            if(!strcmp(argv[1],"--restore-3g4g")) req[3]=0x18;
            puts("Explicit temporary RAT preference change; no band mask or DIAG NV write.");
            int rc=query(ns,any,init,raw,release,0x0033,0,"NAS SET TEMPORARY RAT",req,sizeof(req),15000);
            if(rc)return rc;
            return query(ns,any,init,raw,release,0x0034,0,"NAS VERIFY RAT PREFERENCE",NULL,0,5000);
        }
        puts("Unknown option");return 2;
    }
    int a=query(dms(1,0x24,6),any,init,raw,release,0x0045,1,"DMS GET BAND CAPABILITIES",NULL,0,5000);
    int b=query(nas(1,0x72,6),any,init,raw,release,0x0034,0,"NAS GET SYSTEM SELECTION PREFERENCE",NULL,0,5000);
    int c=query(ns,any,init,raw,release,0x0024,0,"NAS GET SERVING SYSTEM",NULL,0,5000);
    int d=query(ns,any,init,raw,release,0x0031,0,"NAS GET RF BAND INFORMATION",NULL,0,5000);
    int e=query(ns,any,init,raw,release,0x004F,0,"NAS GET SIGNAL INFO",NULL,0,5000);
    int f=query(ns,any,init,raw,release,0x004D,0,"NAS GET SYSTEM INFO",NULL,0,5000);
    int g=query(ns,any,init,raw,release,0x0043,0,"NAS GET CELL LOCATION INFO",NULL,0,5000);
    puts("END - no NV writes");
    return a||b||c||d||e||f||g;
}
