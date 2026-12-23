#define INITGUID
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <tdh.h>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <string>
#include <thread>
#include <vector>
static const GUID PKT = {0x4d4f80d9,0xc8bd,0x4d73,{0xbb,0x5b,0x19,0xc9,0x04,0x02,0xc5,0xac}};
static std::map<int,int> counts; static int shown=0;
static void WINAPI cb(PEVENT_RECORD e){
  if(memcmp(&e->EventHeader.ProviderId,&PKT,sizeof(GUID))) return;
  int id=e->EventHeader.EventDescriptor.Id; int n=counts[id]++;
  if(n<2 || (id==160 && n<14)){
    printf("EVENT id=%d ver=%d kw=%llx len=%u ts=%lld\n",id,e->EventHeader.EventDescriptor.Version,(unsigned long long)e->EventHeader.EventDescriptor.Keyword,e->UserDataLength,(long long)e->EventHeader.TimeStamp.QuadPart);
    if(n<1){ DWORD sz=0; TdhGetEventInformation(e,0,nullptr,nullptr,&sz); std::vector<BYTE> b(sz); auto*i=(PTRACE_EVENT_INFO)b.data();
      if(sz && !TdhGetEventInformation(e,0,nullptr,i,&sz)) for(ULONG k=0;k<i->TopLevelPropertyCount;k++){auto&p=i->EventPropertyInfoArray[k]; printf("   %ls intype=%u flags=%x len=%u\n",(wchar_t*)(b.data()+p.NameOffset),(p.Flags&1)?0:p.nonStructType.InType,p.Flags,p.length);} }
    auto*d=(BYTE*)e->UserData; for(int k=0;k<e->UserDataLength&&k<110;k++) printf("%02x%s",d[k],k%16==15?"\n":" "); printf("\n");
  } fflush(stdout);
}
int main(int argc,char**argv){
  const wchar_t* name=L"AgKalkanProbe"; std::vector<BYTE> buf(sizeof(EVENT_TRACE_PROPERTIES)+256); auto*p=(PEVENT_TRACE_PROPERTIES)buf.data();
  auto init=[&]{memset(buf.data(),0,buf.size());p->Wnode.BufferSize=(ULONG)buf.size();p->Wnode.Flags=WNODE_FLAG_TRACED_GUID;p->Wnode.ClientContext=1;p->BufferSize=256;p->MinimumBuffers=16;p->MaximumBuffers=128;p->LogFileMode=EVENT_TRACE_REAL_TIME_MODE;p->FlushTimer=1;p->LoggerNameOffset=sizeof(EVENT_TRACE_PROPERTIES);};
  init(); ControlTraceW(0,name,p,EVENT_TRACE_CONTROL_STOP); init(); TRACEHANDLE s=0; ULONG r=StartTraceW(&s,name,p); printf("StartTrace %lu\n",r);
  r=EnableTraceEx2(s,&PKT,EVENT_CONTROL_CODE_ENABLE_PROVIDER,TRACE_LEVEL_VERBOSE,0xFFFFFFFFFFFFFFFFull,0,0,nullptr); printf("Enable %lu\n",r);
  EVENT_TRACE_LOGFILEW lf{}; lf.LoggerName=(LPWSTR)name; lf.ProcessTraceMode=PROCESS_TRACE_MODE_REAL_TIME|PROCESS_TRACE_MODE_EVENT_RECORD; lf.EventRecordCallback=cb; TRACEHANDLE h=OpenTraceW(&lf); printf("Open %d\n",h!=INVALID_PROCESSTRACE_HANDLE);
  std::thread t([&]{ULONG q=ProcessTrace(&h,1,0,0);printf("ProcessTrace %lu\n",q);});
  for(int i=1;i<argc;i++){printf("RUN %s\n",argv[i]);fflush(stdout);system(argv[i]);}
  system("curl -s -o NUL http://example.com & curl -s -o NUL https://github.com & ping -n 2 1.1.1.1 >NUL"); Sleep(3000);
  system("pktmon status"); init(); ControlTraceW(s,nullptr,p,EVENT_TRACE_CONTROL_STOP); printf("lost ev=%lu buf=%lu\n",p->EventsLost,p->RealTimeBuffersLost); t.join(); CloseTrace(h); system("pktmon stop");
  for(auto&k:counts) printf("count id %d = %d\n",k.first,k.second);
}
