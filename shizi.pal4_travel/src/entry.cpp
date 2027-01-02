#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <wincrypt.h>
#include <cstdio>
#include <cstring>
#include <pal4mods/host.h>
#include "stride.h"
#pragma comment(lib,"advapi32.lib")
#pragma comment(lib,"user32.lib")
namespace {
using namespace travel;
static_assert(sizeof(void*)==4);
const Pal4ModHostV1* host;
Session run{};
bool failed=false,requested=false,started=false;
AutoGate gate;
DWORD threadId;
U lastLog=0;
Snapshot last{};
// 只接受本机核验的原版映像。原版函数均按固定基址调用。
bool supported(){
    wchar_t path[1024];
    DWORD n=GetModuleFileNameW(nullptr,path,1024);
    if(!n||n>=1024||U(GetModuleHandleW(nullptr))!=0x400000)return false;
    HANDLE file=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,0,nullptr);
    if(file==INVALID_HANDLE_VALUE)return false;
    HCRYPTPROV prov=0;HCRYPTHASH hash=0;
    BYTE buf[16384],digest[32];
    DWORD size=32,bytes;
    bool ok=CryptAcquireContextW(&prov,nullptr,nullptr,PROV_RSA_AES,CRYPT_VERIFYCONTEXT) &&
            CryptCreateHash(prov,CALG_SHA_256,0,0,&hash);
    while(ok){
        ok=ReadFile(file,buf,sizeof buf,&bytes,nullptr)!=FALSE;
        if(!ok||!bytes)break;
        ok=CryptHashData(hash,buf,bytes,0)!=FALSE;
    }
    constexpr BYTE known[]={0x9b,0x7f,0x78,0x24,0xb4,0x7c,0xb6,0xa0,0x68,0x93,0xa5,0x44,0x32,0x3b,0xb4,0xf9,
        0x69,0x2a,0x79,0x32,0x1a,0x05,0x2a,0xea,0xbb,0x34,0x1c,0xe4,0x03,0x5f,0x88,0xc3};
    ok=ok&&CryptGetHashParam(hash,HP_HASHVAL,digest,&size,0)&&size==32&&!memcmp(digest,known,32);
    if(hash)CryptDestroyHash(hash);
    if(prov)CryptReleaseContext(prov,0);
    CloseHandle(file);
    return ok;
}
template<class T=U> T readAt(U ptr){
    return *reinterpret_cast<const volatile T*>(ptr);
}
// 只读现成单例，不调用会在标题界面构造对象的访问器。
Snapshot capture(){
    Snapshot s{};
    // 该版本游戏状态对象 +0x18c 指向当前状态。探索态的虚表为 848604。
    U game=readAt(0x8fdedc);
    U entry=game?readAt(game+0x18c):0;
    if(entry>0xffff && entry<0xffff0000)s.world=readAt(entry)==0x848604;
    s.manager=readAt(0x8e43a0);s.arena=readAt(0x8f2d80);s.control=readAt(0x8e4174);
    if(s.arena){s.scene=readAt(s.arena+0x30);s.space=readAt(s.arena+0x10);}
    if(s.control){
        s.enabled=readAt(s.control);s.bound=readAt(s.control+4);
        s.mode=readAt(s.control+0x84);
    }
    if(!s.manager)return s;
    s.leader=readAt(s.manager+0x2c50);
    for(U i=0;i<4;i++){
        U a=s.manager+0xb14*i;
        if(readAt(a+0xb08))s.mask|=1u<<i;
        if(readAt(a+0x1f0))s.active|=1u<<i;
        if(readAt(a+0xb10))s.collision|=1u<<i;
        s.models[i]=readAt(a+0x14);
        s.priority[i]=readAt(a+0x654+0x29c);
        s.pos[i]={readAt<float>(a+0xac),readAt<float>(a+0xb0),readAt<float>(a+0xb4),readAt<float>(a+0xa4)};
    }
    return s;
}
void logLine(const char* msg){host->log(host->context,0,msg);}
struct Engine{
    U manager;
    // 原版 428E50 查询当前地面，两个缓存更新标志均为零，不切换玩家的地板对象。
    bool floor(Pose& p){
        U adapter=readAt(0x8e41dc);
        if(!adapter||!readAt(adapter+8))return false;
        using Probe=int(__thiscall*)(void*,const Pose*,float,float,Pose*);
        Pose hit{};
        if(!reinterpret_cast<Probe>(0x428e50)(reinterpret_cast<void*>(adapter),&p,35.f,45.f,&hit)
           || !valid(hit)||fabsf(hit.y-p.y)>34||fabsf(hit.x-p.x)>1||fabsf(hit.z-p.z)>1)return false;
        p.y=hit.y;return true;
    }
    // 只查询原版主地面的墙体列表，使用临时上下球体，不注册实体或调用事件检测。
    bool wall(Pose a,Pose b){
        U adapter=readAt(0x8e41dc);
        if(!adapter)return true;
        U obj=readAt(adapter+8);
        if(!obj)return true;
        if(readAt(obj)!=0x84272c||!readAt(obj+0x20))return false;
        float upper[]={a.x,a.y+98,a.z,18.f},lower[]={a.x,a.y+40,a.z,18.f};
        float delta[]={b.x-a.x,b.y-a.y,b.z-a.z};
        U block=0;
        using Check=int(__thiscall*)(void*,float*,float*,float*,U*,U,U);
        int hit=reinterpret_cast<Check>(0x5ff3d0)(reinterpret_cast<void*>(obj),upper,lower,delta,&block,0,0);
        return block||hit;
    }
    void log(const char* msg){
        char line[160];sprintf_s(line,"[Travel/P1] %s",msg);logLine(line);
    }
    void place(U id,Pose p){
        // 原版 giPlayerSetPosRot，参数为槽号、三维坐标与纵轴朝向。
        using Set=void(__cdecl*)(int,float,float,float,float);
        reinterpret_cast<Set>(0x5d7d90)(id,p.x,p.y,p.z,p.yaw);
    }
    void reactivate(U id){
        using Active=void(__thiscall*)(void*,int);
        reinterpret_cast<Active>(0x442920)(reinterpret_cast<void*>(manager+id*0xb14),1);
    }
    void show(U id,bool on){
        using Visible=void(__cdecl*)(int,int);
        reinterpret_cast<Visible>(0x5d3a20)(id,on?1:0);
        char line[48];sprintf_s(line,"slot=%u show=%d",id,on);log(line);
    }
    void motion(U id,int index){
        // 与原版领队切换一致，调用动作组件的第二个虚函数。
        U self=manager+id*0xb14+0x170;
        using Play=void(__thiscall*)(void*,const char*);
        auto fn=reinterpret_cast<Play>(readAt(readAt(self)+4));
        fn(reinterpret_cast<void*>(self),readAt<const char*>(0x8a76a4+4*(index-1)));
        log(index==1?"C01":index==2?"C02":"C03");
    }
};
// 仅接管已通过原版输入检查的 Tab 分支。其他入口保持原版行为。
bool handoff=false,panEnabled=false;
CameraMove pan;
PanClock cameraClock;
// 使用高分辨率时钟，避免系统默认计时粒度造成连帧停滞。
U realMs(){
    LARGE_INTEGER n{},freq{};
    QueryPerformanceCounter(&n);QueryPerformanceFrequency(&freq);
    return U(n.QuadPart/freq.QuadPart*1000+(n.QuadPart%freq.QuadPart)*1000/freq.QuadPart);
}
void reportCamera(){
    char msg[150];
    sprintf_s(msg,"[Travel/camera] finished frames=%u maxGapMs=%u elapsedMs=%u",
        cameraClock.frames,cameraClock.longest,cameraClock.elapsed);logLine(msg);
}
U activeCamera(){
    U manager=readAt(0x90f124);
    U wrapper=manager?readAt(manager+0x30):0;
    return wrapper?readAt(wrapper):0;
}
TurnGuard guard;
bool tailReady=false;
// 仅过滤两条移动分支的自动回正调用，鼠标、剧情及其他相机仍走原版。
bool transitioning(void* control,U cam,U actor){
    if(GetCurrentThreadId()!=threadId||failed||!guard.actor||gate.paused||!run.armed||
       U(control)!=run.start.control||actor!=guard.actor||cam!=guard.camera)return false;
    __try{
        Snapshot s=capture();
        if(!s.world||!s.ready()||!s.same(run.start)||s.bound!=actor||activeCamera()!=cam||
           readAt(cam+0x34)!=actor+0x1ec){guard.actor=0;return false;}

        return true;
    }__except(EXCEPTION_EXECUTE_HANDLER){guard.actor=0;return false;}
}
int __fastcall autoTurn(void* control,void*,U cam,U actor,float step){
    using Turn=int(__thiscall*)(void*,U,U,float);
    auto native=reinterpret_cast<Turn>(0x424440);
    if(transitioning(control,cam,actor)){
        float gain=guard.weight(realMs());
        if(gain<=0){++guard.skips;return 1;}
        if(gain<1){
            // 只缩放原版角速度步长，不替玩家指定角度。保留下一帧渐转，避免接着强制回正。
            ++guard.blends;
            native(control,cam,actor,step*gain);
            return 1;
        }
    }
    return native(control,cam,actor,step);
}
Pose cameraPoint(U cam){
    return {readAt<float>(cam+0x74),readAt<float>(cam+0x78),readAt<float>(cam+0x7c),0};
}
// 只在切换过渡时改写本次提交的观察目标，保留游戏自己的视角、距离与矩阵更新。
using SetTarget=void(__thiscall*)(void*,const float*,U);
void __fastcall submitTarget(void* self,void*,const float* point,U mode){
    auto original=reinterpret_cast<SetTarget>(0x5e9c60);
    if(GetCurrentThreadId()!=threadId||failed||!pan.active||U(self)!=pan.camera||!point){
        original(self,point,mode);return;
    }
    Pose target{point[0],point[1],point[2],0};
    Snapshot state=capture();
    if(!state.world||!state.ready()||state.bound!=pan.actor||!valid(target)||
       readAt(U(self)+0x34)!=pan.actor+0x1ec){
        pan.active=false;original(self,point,mode);return;
    }
    // 静止模型的挂点可能滞后一帧，水平目标始终跟随当前领队实时坐标。
    target.x=readAt<float>(pan.actor+0xac);
    target.z=readAt<float>(pan.actor+0xb4);
    cameraClock.submitted=true;
    U elapsed=cameraClock.step(realMs());
    // 过渡末段逐渐交回原生挂点，避免结束帧从逻辑坐标跳回骨骼挂点。
    Pose nativePoint{point[0],point[1],point[2],0};
    Pose out=pan.blend(target,nativePoint,pan.since+elapsed);
    if(elapsed>=pan.duration){pan.active=false;reportCamera();}
    float xyz[]={out.x,out.y,out.z};
    original(self,xyz,mode);
}
void advanceCamera(const Snapshot& s){
    if(!pan.active)return;
    if(!s.world||!s.ready()||gate.paused||s.bound!=pan.actor||activeCamera()!=pan.camera||
       readAt(pan.camera+0x34)!=pan.actor+0x1ec){
        pan.active=false;logLine("[Travel/camera] owner changed");return;
    }
    // 当原版已经提交过焦点时，不在同一帧再次驱动相机。
    if(cameraClock.submitted){cameraClock.submitted=false;return;}
    using Follow=int(__thiscall*)(void*,int);
    reinterpret_cast<Follow>(0x5e95d0)(reinterpret_cast<void*>(pan.camera),1);
    cameraClock.submitted=false;

}
// 58EF71 只包围探索世界绘制。绘制后立即还原原版控制坐标，不把视觉偏移带入下一轮输入。
#include "clock.inl"
bool renderReady=false;
bool resumePending=false,flightMod=false;
GroundGuard groundGuard;
// 重新取得控制后，只平滑当前探索相机的小幅偏移，不复用剧情镜头和转场前的位置。
void resumeFocus(const Snapshot& s,U now){
    if(!resumePending||!s.world||!s.ready()||gate.paused)return;
    resumePending=false;
    if(!panEnabled||pan.active||s.mask==(1u<<s.leader))return;
    U cam=activeCamera();
    if(!cam||readAt(cam+0x34)!=s.bound+0x1ec)return;
    Pose focus=cameraPoint(cam),lead=s.pos[s.leader];
    if(!valid(focus)||Session::flat(focus,lead)>50||fabsf(focus.y-lead.y)>130)return;
    if(tailReady)guard={cam,s.bound,now};
    pan.start(cam,s.bound,focus,lead,now);pan.duration=155;pan.inPlace=true;cameraClock={now};
    logLine("[Travel/camera] resume: local anchor");
}
// 渲染过程不注册、移除或重新绑定角色，避免在剧情释放实体时修改绘制队列。
bool scripted=false;
U stableFrames=0;
Snapshot priorReturn{};
U worldDraws=0;
bool visualPose(U world,Snapshot& s,Pose& p){
    auto& r=run.relay;
    if(!r.active||failed||gate.paused||!run.armed||world!=run.start.arena)return false;
    s=capture();
    if(!s.world||!s.ready()||!s.same(run.start)||s.leader!=r.to||
       s.models[r.to]!=run.start.models[r.to]||s.mask!=run.start.mask)return false;
    Engine e{s.manager};Pose lead=s.pos[r.to];U now=realMs();float t=r.progress(now);
    if(t>=1)return false;
    p=r.approach(lead,t);
    if(!valid(p)||Session::flat(p,r.shown)>52||!e.floor(p)||fabsf(p.y-r.shown.y)>18||
       e.wall(r.shown,p)){
        logLine("[Travel/relay] route blocked");run.finishRelay(s,e);return false;
    }
    p.yaw=r.facing(p,lead,t,now);r.lastDraw=now;
    r.shown=p;++r.frames;return true;
}
U __fastcall drawWorld(void* world,void*,U view){
    using Draw=U(__thiscall*)(void*,U);
    auto draw=reinterpret_cast<Draw>(0x519c50);
    if(GetCurrentThreadId()!=threadId||failed)return draw(world,view);
    ++worldDraws;
    Snapshot s{};Pose p{};bool show=false;
    __try{show=visualPose(U(world),s,p);
        // 用显示位置采样，跟随逻辑可能在同一帧前后各执行一次，动画只在绘制前校正。
        if(!gate.paused&&run.armed&&U(world)==run.start.arena){
            if(!show)s=capture();
            if(s.world&&s.ready()&&s.same(run.start)&&s.mask==run.start.mask){
                for(U id=0;id<4;id++){
                    const auto& m=run.member[id];
                    if(id==s.leader&&show){
                        syncFoot(s,id,p,4);
                    }else if(id!=s.leader&&m.owned&&m.model==s.models[id]&&(s.active&(1u<<id))){
                        syncFoot(s,id,s.pos[id],m.action);
                    }else clocks[id]={};
                }
            }else for(auto& c:clocks)c={};
        }else for(auto& c:clocks)c={};}
    __except(EXCEPTION_EXECUTE_HANDLER){show=false;failed=true;logLine("[Travel/relay] pose fault");}
    if(!show)return draw(world,view);
    Engine e{s.manager};U result=0;
    __try{
        e.place(s.leader,p);
        result=draw(world,view);
    }__finally{
        e.place(s.leader,s.pos[s.leader]);
    }
    return result;
}
// 读取宿主本轮实际启用列表。较早的宿主仅按已加载模块判断。
bool activeMod(const char* id,const wchar_t* dll=nullptr){
    if(host->struct_size>=PAL4_MOD_HOST_V1_ACTIVE_SIZE&&host->is_mod_active)
        return host->is_mod_active(host->context,id)!=0;
    return dll&&GetModuleHandleW(dll);
}
bool mouseCamera=false,townLeader=false;
struct StageMask {U manager=0,bits=0;};
StageMask stage;
void restoreStage(){
    auto saved=stage;stage={};
    if(!saved.bits||readAt(0x8e43a0)!=saved.manager)return;
    Engine e{saved.manager};
    for(U i=0;i<4;i++)if(saved.bits&(1u<<i))e.reactivate(i);
}
// Tab 排序返回到 HUD 选人之间只经过队列优先级轮换。城镇插件会在这个窗口读取可见位。
// 442920 只写活动位，不移除实体。进入 441730 前恢复，不跨场景沿用对象。
void __cdecl sortForTab(U first,U lastItem,U compare,U flags){
    using Sort=void(__cdecl*)(U,U,U,U);
    reinterpret_cast<Sort>(0x4774a0)(first,lastItem,compare,flags);
    if(GetCurrentThreadId()!=threadId||failed||!townLeader||!run.armed||gate.paused)return;
    __try{
        Snapshot s=capture();
        if(!s.world||!s.ready()||!s.same(run.start))return;
        auto name=readAt<const char*>(s.arena+0xc8);
        if(!name||!strstr(name,"PAL4-script:[Q")||strstr(name,"Q13_Q13"))return;
        U mask=run.stageMask(s);stage={s.manager,0};
        using Flag=void(__thiscall*)(void*,int);
        for(U i=0;i<4;i++)if(mask&(1u<<i)){
            reinterpret_cast<Flag>(0x442920)(reinterpret_cast<void*>(s.manager+i*0xb14),0);
            stage.bits|=1u<<i;
        }
    }__except(EXCEPTION_EXECUTE_HANDLER){restoreStage();townLeader=false;logLine("[Travel/compat] stage guard disabled");}
}
using Switch=void(__thiscall*)(void*,U);
void __fastcall switchLeader(void* manager,void*,U slot){
    auto original=reinterpret_cast<Switch>(0x441730);
    if(GetCurrentThreadId()==threadId&&stage.bits)restoreStage();
    if(GetCurrentThreadId()!=threadId||failed||!run.armed||gate.paused||slot>=4||U(manager)!=run.start.manager){
        original(manager,slot);return;
    }
    Snapshot pre{};Pose origin{};U cam=0;float yaw=0;
    U to=slot,actor=U(manager)+slot*0xb14;
    bool prepared=false,direct=false,resume=false;Relay plan{};Pose shown{};
    __try{
        guard={};pre=capture();
        // HUD 已把角色指针转换为槽位编号，菜单及手柄共用该调用。
        if(run.canChange(pre,to)){
            Engine e{pre.manager};
            bool rapid=run.relay.active;resume=run.resumePose(pre,shown,e);
            run.finishRelay(pre,e);
            direct=run.direct(pre,to,e);
            if(renderReady&&worldDraws&&direct&&!rapid)plan=run.planRelay(pre,to,e);
            if(!plan.active)logLine(rapid?"[Travel/relay] fallback rapid":"[Travel/relay] fallback route or renderer");
            cam=panEnabled?activeCamera():0;
            if(cam){origin=cameraPoint(cam);yaw=readAt<float>(cam+0x3c);}
            pan.active=false;
            // 原版会自行将新领队注册进场景，先撤销其跟随注册，其他伙伴全程不动。
            e.show(to,false);
            prepared=true;
        }
    }__except(EXCEPTION_EXECUTE_HANDLER){
        failed=true;logLine("[Travel] prepare fault; disabled");
    }
    original(manager,slot);
    if(!prepared)return;
    __try{
        Snapshot post=capture();
        Engine e{post.manager};
        bool ok=run.change(pre,post,to,direct,realMs(),e,plan,resume?&shown:nullptr);
        if(ok&&run.relay.active){
            char trace[144];sprintf_s(trace,"[Travel/relay] start %u->%u run=%d walk=%d pace=%.1f duration=%u",
                pre.leader,to,run.relay.running,run.relay.walking,run.relay.entryPace,run.relay.duration);logLine(trace);
        }
        else if(plan.active)logLine("[Travel/relay] fallback binding");
        if(ok&&cam&&cam==activeCamera()&&valid(origin)&&distance(origin,pre.pos[pre.leader])<360&&
           readAt(cam+0x34)==actor+0x1ec){
            // 423E43 会在绑定时按新角色朝向重置相机。仅抵消本次同步校正，不拦截后续手动转镜。
            float engineYaw=readAt<float>(cam+0x3c);
            if(std::isfinite(yaw)&&std::isfinite(engineYaw)&&fabsf(yawDifference(yaw,engineYaw))>.001f){
                using SetYaw=void(__thiscall*)(void*,float,U);
                reinterpret_cast<SetYaw>(0x5e9d20)(reinterpret_cast<void*>(cam),yaw,1);
            }
            char angle[160];
            sprintf_s(angle,"[Travel/yaw] before=%.2f native=%.2f final=%.2f",yaw,engineYaw,readAt<float>(cam+0x3c));
            logLine(angle);
            Pose destination=direct?pre.pos[to]:post.pos[to];
            U time=realMs();cameraClock={time};
            if(tailReady)guard={cam,actor,time};
            if(run.relay.active){
                // 接位期间只消除绑点差值，沿用玩家的实时水平移动，不追逐队友模型。
                pan.start(cam,actor,origin,pre.pos[pre.leader],time);
                pan.duration=165;pan.inPlace=true;
                advanceCamera(post);
            }else{
            pan.start(cam,actor,origin,destination,time);
            char diagnostic[170];
            sprintf_s(diagnostic,"[Travel/camera] duration=%u actor=%08X target=%08X origin=%.1f,%.1f dest=%.1f,%.1f",
                pan.duration,actor,readAt(cam+0x34),origin.x,origin.z,destination.x,destination.z);
            logLine(diagnostic);
            advanceCamera(post);
            }
        }
        char line[160];
        sprintf_s(line,"[Travel/switch] %u -> %u direct=%d completed=%d active=%X",pre.leader,to,direct,ok,capture().active);
        logLine(line);
    }__except(EXCEPTION_EXECUTE_HANDLER){
        failed=true;logLine("[Travel] handoff fault; disabled");
    }
}
bool installCall(U address,U previous,U replacement){
    // 已在清单声明这五字节。遇到其他实现或版本不符时保留原有入口。
    auto site=reinterpret_cast<BYTE*>(address);
    if(site[0]!=0xe8||readAt(address+1)!=previous-address-5)return false;
    HMODULE module=nullptr;
    if(!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_PIN,
        reinterpret_cast<LPCWSTR>(&switchLeader),&module))return false;
    DWORD prior=0,ignored=0;
    if(!VirtualProtect(site,5,PAGE_EXECUTE_READWRITE,&prior))return false;
    U rel=replacement-address-5;
    memcpy(site+1,&rel,4);
    FlushInstructionCache(GetCurrentProcess(),site,5);
    VirtualProtect(site,5,prior,&ignored);
    return true;
}
bool focused(){
    DWORD pid=0;GetWindowThreadProcessId(GetForegroundWindow(),&pid);
    return pid==GetCurrentProcessId();
}
bool key(int vk){return (GetAsyncKeyState(vk)&0x8000)!=0;}
void update(bool before){
    U now=realMs();
    if(!started){
        if(before)return;
        started=true;threadId=GetCurrentThreadId();
        if(!supported()){failed=true;logLine("[Travel] unsupported EXE");return;}
        // 五人实现另有角色管理与城镇换人逻辑。在核实第五槽布局前不要读四槽固定偏移。
        if(activeMod("aither.xuanxiao_party")){
            failed=true;logLine("[Travel/compat] five-member layout unsupported; follow off");return;
        }
        flightMod=activeMod("aither.sword_flight");
        mouseCamera=activeMod("aither.camera_drag",L"aither_camera_drag.dll");
        townLeader=activeMod("aither.town_leader",L"aither_town_leader.dll");
        handoff=installCall(0x47b255,0x441730,U(&switchLeader));
        if(townLeader&&(!handoff||!installCall(0x47b023,0x4774a0,U(&sortForTab)))){
            failed=true;logLine("[Travel/compat] town hook conflict; follow disabled");return;
        }
        char mods[220];sprintf_s(mods,"[Travel/compat] town=%d drag=%d pad=%d four=%d speed=%d battle=%d",
            townLeader,mouseCamera,activeMod("pal4plus.gamepad"),activeMod("shizi.four_party"),
            activeMod("shizi.combat_speed"),activeMod("shizi.pal3_battle_demo")||activeMod("shizi.battle_compat"));
        logLine(mods);
        panEnabled=handoff&&installCall(0x5e95e7,0x5e9c60,U(&submitTarget));
        renderReady=panEnabled&&installCall(0x58ef71,0x519c50,U(&drawWorld));
        logLine(renderReady?"[Travel/relay] ready":"[Travel/relay] unavailable");
        tailReady=panEnabled&&installCall(0x42498a,0x424440,U(&autoTurn))&&
            installCall(0x424a45,0x424440,U(&autoTurn));
        logLine(tailReady?"[Travel/turn] ready":"[Travel/turn] unavailable");
        logLine(panEnabled?"[Travel/camera] ready":"[Travel/camera] unavailable");
        logLine(handoff?"[Travel] Tab handoff ready":"[Travel] Tab handoff unavailable");
        logLine("[Travel/P0] 0.3.9 auto follow; Ctrl+F9 pauses/resumes.");
    }
    if(threadId!=GetCurrentThreadId())return;
    // 普通交互、菜单与地图键均不撤队。仅在没有换人入口时保留 Tab 退让。
    bool cancel=!handoff&&key(VK_TAB);
    if(stage.bits)restoreStage();
    if(before&&!cancel)return;
    Snapshot s=capture();
    if(flightMod&&!before&&s.world&&s.ready()){
        Pose pos=s.pos[s.leader];Engine probe{s.manager};
        bool was=groundGuard.suspended;
        bool found=probe.floor(pos);
        if(!groundGuard.check(found,pos.y-s.pos[s.leader].y,now)){
            cancel=true;pan.active=false;guard={};
        }
        if(was!=groundGuard.suspended)
            logLine(was?"[Travel/compat] grounded":"[Travel/compat] off ground; suspend");
    }
    bool paused=gate.paused;
    bool want=gate.allow(s,now,cancel,key(VK_F9)&&key(VK_CONTROL)&&focused());
    // 只有同场景、失去控制且剧情挪过实体才延后恢复。普通对话、菜单、战斗保持原队。
    if(run.armed&&s.world&&!s.ready()&&s.same(run.start)){
        for(U i=0;i<4;i++){
            const auto& m=run.member[i];
            if(m.owned&&m.model==s.models[i]&&distance(m.last,s.pos[i])>2)scripted=true;
        }
        stableFrames=0;
    }
    if(gate.paused||cancel||!run.armed||!s.same(run.start)){
        resumePending=false;scripted=false;stableFrames=0;
    }
    if(scripted&&want&&!before){
        // 让原版结束黑场和任务清理。只读等待，不反复销毁旧队伍。
        if(++stableFrames<4){priorReturn=s;return;}
        U kept=run.reclaim(s,priorReturn);
        char msg[80];sprintf_s(msg,"[Travel/resume] retained=%X active=%X",kept,s.active);logLine(msg);
        scripted=false;stableFrames=0;logLine("[Travel/P1] script settled");
    }
    if(paused!=gate.paused)logLine(gate.paused?"[Travel] paused":"[Travel] auto");
    bool changed=want!=requested;
    requested=want;
    Engine engine{s.manager};
    if(!before && (changed||s.world!=last.world||now-lastLog>=2000||!s.same(last)||s.mask!=last.mask||
        s.leader!=last.leader||s.active!=last.active||s.enabled!=last.enabled||
        memcmp(s.priority,last.priority,sizeof s.priority))){
        char line[512];
        sprintf_s(line,"[Travel/P0] world=%u scene=%08X mgr=%08X leader=%u mask=%X active=%X collision=%X priority=%d,%d,%d,%d enabled=%u bound=%08X models=%08X,%08X,%08X,%08X mode=%u ready=%d pos0=%.2f,%.2f,%.2f pos1=%.2f,%.2f,%.2f",
            s.world,s.scene,s.manager,s.leader,s.mask,s.active,s.collision,s.priority[0],s.priority[1],s.priority[2],s.priority[3],
            s.enabled,s.bound,s.models[0],s.models[1],s.models[2],s.models[3],s.mode,s.ready(),s.pos[0].x,s.pos[0].y,s.pos[0].z,s.pos[1].x,s.pos[1].y,s.pos[1].z);
        logLine(line);lastLog=now;last=s;
    }
    if(!s.world||!s.ready()){
        if(run.armed)resumePending=true;
        pan.active=false;guard={};
    }else if(!before&&!cancel)resumeFocus(s,now);
    U routeBefore=0;
    for(U i=0;i<4;i++)if(run.routes[i].pursuing)routeBefore|=1u<<i;
    Relay prev=run.relay;
    if(!run.armed||!requested||!s.world||!s.ready()||!s.same(run.start))
        for(auto& c:clocks)c={};
    run.tick(s,requested,now,engine);
    // 只在进入、离开绕行或已有两秒采样点记录，区分卡墙与剧情暂停。
    if(!before&&run.armed&&s.world&&s.ready()){
        for(U i=0;i<4;i++){
            const auto& r=run.routes[i];
            if(r.pursuing!=bool(routeBefore&(1u<<i))||(r.pursuing&&now==lastLog)){
                char msg[160];
                sprintf_s(msg,"[Travel/route] slot=%u detour=%d gap=%.1f points=%u searching=%d retries=%u",
                    i,r.pursuing,Session::flat(s.pos[i],s.pos[s.leader]),r.count,run.search.owner==i,r.failures);
                logLine(msg);
            }
        }
    }
    if(!before&&run.armed&&now==lastLog){
        char msg[220];
        sprintf_s(msg,"[Travel/stride] draw=%u anim=%.3f/%.3f/%.3f/%.3f action=%d/%d/%d/%d",
            worldDraws,clocks[0].seconds,clocks[1].seconds,clocks[2].seconds,clocks[3].seconds,
            clocks[0].clip,clocks[1].clip,clocks[2].clip,clocks[3].clip); logLine(msg);
    }
    if(prev.active&&!run.relay.active){
        char msg[112];sprintf_s(msg,"[Travel/relay] end elapsedMs=%u frames=%u",now-prev.since,prev.frames);
        logLine(msg);
    }
    if(guard.actor){
        bool same=run.armed&&!gate.paused&&s.world&&s.ready()&&s.same(run.start)&&
                  s.bound==guard.actor&&activeCamera()==guard.camera;
        guard.update(now,same);
        if(!guard.actor){
            char msg[128];sprintf_s(msg,"[Travel/turn] released elapsedMs=%u skips=%u blends=%u",
                now-guard.since,guard.skips,guard.blends);logLine(msg);
        }
    }
    if(!before)advanceCamera(s);
}
int32_t PAL4_MOD_CALL frame(void*,const Pal4ModEventV1* event){
    if(failed)return 0;
    __try{ update(event->phase==PAL4_MOD_BEFORE); }
    __except(GetExceptionCode()==EXCEPTION_ACCESS_VIOLATION?EXCEPTION_EXECUTE_HANDLER:EXCEPTION_CONTINUE_SEARCH){
        failed=true;logLine("[Travel] access fault: disabled for session, restart without saving");
    }
    return 0;
}
}
extern "C" int32_t PAL4_MOD_CALL pal4_mod_register_v1(const Pal4ModHostV1* h){
    if(!h||h->struct_size<PAL4_MOD_HOST_V1_BASE_SIZE||h->abi_version!=1||!h->log||!h->subscribe)return 0;
    host=h;
    return h->subscribe(h->context,PAL4_MOD_EVENT_FRAME,PAL4_MOD_BEFORE,frame,nullptr)&&
        h->subscribe(h->context,PAL4_MOD_EVENT_FRAME,PAL4_MOD_AFTER,frame,nullptr);
}
