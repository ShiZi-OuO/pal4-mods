// 只同步当前仍由本模块持有、且原版动作名称匹配的角色。其它动画由游戏接管。
FootClock clocks[4];
void syncFoot(const Snapshot& s,U id,Pose p,int action){
    auto& clock=clocks[id];
    if(action!=2&&action!=3&&action!=4){clock={};return;}
    void* self=(void*)(s.manager+id*0xb14+0x170);
    using Name=const char*(__thiscall*)(void*);
    using Time=float(__thiscall*)(void*);
    const char* name=Name(0x669cc0)(self);
    // 换位时，原版控制器可能把接位者从跑步改回走路，跟随实播动作。
    if(action==4&&name)action=_stricmp(name,readAt<const char*>(0x8a76a4+8))?2:3;
    if(!name||_stricmp(name,readAt<const char*>(0x8a76a4+4*(action-1)))){clock={};return;}
    // 每个槽首次观察到走、跑时各记一次，避免持续刷屏。
    static U recorded=0;U bit=1u<<(id*2+action-2);
    if(!(recorded&bit)){
        char msg[96];sprintf_s(msg,"[Travel/gait] slot=%u clip=%d speed=%.1f",id,action,soleSpeed(id,action));
        logLine(msg);recorded|=bit;
    }
    float duration=Time(0x669c40)(self),native=Time(0x669c60)(self);
    if(!(duration>.05f&&duration<10.f&&native>=0&&native<=duration)){clock={};return;}
    if(clock.model!=s.models[id]||!clock.clip||hypotf(clock.last.x-p.x,clock.last.z-p.z)>52.f)
        native=distanceTime(id,action,native,duration);
    float at=clock.advance(s.models[id],id,action,p,duration,native);
    if(at>=0)reinterpret_cast<int(__thiscall*)(void*,float)>(0x669bc0)(self,contactTime(id,action,at,clock.period));
}
