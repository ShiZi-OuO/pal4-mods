#define NOMINMAX
#include "../src/stride.h"
#include <windows.h>
#include <pal4mods/host.h>
#include <cassert>
#include <cstdio>
#include <cstring>
using namespace travel;
// 替身不访问游戏，只记录位置、显隐和动作调用。
struct Mock {
    Snapshot s{};
    U adds=0,removes=0,writes=0;int actions[4]{};
    bool ground=true,allowLeader=false;
    float limit=1e7f;
    bool wall(Pose,Pose q){return fabsf(q.x)>limit;}
    Mock(){
        s.manager=10;s.scene=11;s.control=12;s.arena=13;
        s.enabled=s.world=1;
        for(U i=0;i<4;i++){s.models[i]=20+i;s.priority[i]=i;}
        load(0,3);
    }
    void load(U lead,U mask){
        s.leader=lead;s.mask=mask;s.active=1u<<lead;s.bound=s.manager+0xb14*lead;
    }
    void log(const char*){}
    bool floor(Pose& p){p.y=0;return ground;}
    void reactivate(U id){assert(id!=s.leader);s.active|=1u<<id;}
    void show(U id,bool on){
        assert(id!=s.leader);
        if(on){assert(!(s.active&(1u<<id)));++adds;s.active|=1u<<id;}
        else{++removes;s.active&=~(1u<<id);}
    }
    void place(U id,Pose p){assert(allowLeader||id!=s.leader);++writes;s.pos[id]=p;}
    void motion(U id,int n){assert((allowLeader||id!=s.leader)&&n>=1&&n<=3);actions[id]=n;}
};
Pal4ModCallbackV1 handlers[3]{};
bool denied;
void PAL4_MOD_CALL report(void*,U,const char* line){denied=strstr(line,"unsupported EXE")!=nullptr;}
int32_t PAL4_MOD_CALL sub(void*,U id,U phase,Pal4ModCallbackV1 fn,void*){
    assert(id==PAL4_MOD_EVENT_FRAME&&phase>=1&&phase<=2);handlers[phase]=fn;return 1;
}
int main(){setvbuf(stdout,nullptr,_IONBF,0);
    // 覆盖所有有效队员组合和领队，静止即可加入。始终不操作受控角色。
    for(U mask=1;mask<=15;mask++)for(U lead=0;lead<4;lead++)if(mask&(1u<<lead)){
        Mock m;Session f;auto& a=m.s;m.load(lead,mask);AutoGate g;
        assert(g.allow(a,0,false,false)==(mask!=(1u<<lead)));
        f.tick(a,g.allow(a,200,false,false),200,m);
        assert(a.active==mask);
        for(U i=0;i<4;i++)if(mask&(1u<<i))for(U j=0;j<i;j++)
            if(mask&(1u<<j))assert(distance(a.pos[i],a.pos[j])>=43);
        f.tick(a,false,300,m);assert(a.active==(1u<<lead));
    }
    Mock m;Session f;AutoGate g;auto& a=m.s;
    a.priority[1]=3;a.priority[3]=1;m.load(0,15);
    U ids[4];assert(a.order(ids)==4&&ids[1]==3&&ids[2]==2&&ids[3]==1);
    // 反复打开菜单和对话，保持站位且不再发出隐藏、重生、移动指令。
    for(U party:{3u,7u,15u}){
        Mock field;Session h;AutoGate autoGate;field.load(0,party);
        auto& snap=field.s;
        auto frame=[&](U t){h.tick(snap,autoGate.allow(snap,t,false,false),t,field);};
        frame(1);U initial=field.adds,writes=field.writes;
        for(U i=1;i<101;i++){
            snap.world=i%2;snap.enabled=!snap.world;frame(i*200);frame(i*200+45);
            assert(h.suspended&&snap.active==party&&field.writes==writes);
            snap.world=snap.enabled=1;frame(i*200+99);
            assert(!h.suspended&&field.removes==0&&field.adds==initial&&field.writes==writes);
        }
        // 原版战斗清掉可见位时，第一帧回原站位，不等待、不移动领队。
        Pose old=snap.pos[1];snap.world=0;snap.active=0;frame(26000);
        snap.world=1;snap.active=1;snap.pos[1]={};frame(27999);
        assert(snap.active==party&&field.adds==initial*2&&field.removes==0&&distance(old,snap.pos[1])<.01f);
        // 剧情已改位置的演员不再归跟随逻辑接管。
        snap.enabled=0;frame(28001);snap.pos[1].z+=50;snap.enabled=1;frame(28002);
        assert(!h.member[1].owned&&field.removes==0);
    }
    // 剧情把成员挪回队伍，不重复注册。仍在移动的、带碰撞的演员必须交还给剧情。
    {
        Mock field;Session h;field.load(0,15);auto& snap=field.s;h.tick(snap,true,1,field);
        snap.enabled=0;h.tick(snap,false,100,field);snap.enabled=1;
        snap.pos[1].x+=30;snap.pos[2].z+=22;snap.collision=8;
        Snapshot prev=snap;prev.pos[2].x-=2;
        assert(h.reclaim(snap,prev)==2);h.tick(snap,true,200,field);
        assert(h.member[1].owned&&!h.member[2].owned&&!h.member[3].owned);
        assert(field.adds==3&&field.removes==0);
    }
    // 连续切图、读档与原地复用相同管理器的情况。
    for(U i=0;i<100;i++){
        a.world=0;a.active=0;f.tick(a,false,i*1000,m);
        a.world=1;m.load(i%4,15);a.pos[i%4]={float(i*500),0,0,0};
        f.tick(a,true,i*1000+300,m);assert(a.active==15);
        for(U j=1;j<80;j++){
            a.pos[i%4].z+=5;f.tick(a,true,i*1000+300+8*j,m);
        }
        assert(a.active==15);
    }
    assert(m.adds==300);
    // 模拟战后还原、剧情锁定、恢复同一队伍、近距离折返和暂停。
    a.enabled=0;assert(!g.allow(a,0,false,false));f.tick(a,false,0,m);
    a.enabled=1;m.load(0,3);a.pos[0]={};assert(g.allow(a,20,false,false));
    f.tick(a,g.allow(a,200,false,false),200,m);assert(a.active==3);
    float nearest=1000;
    for(U i=1;i<=120;i++){
        a.pos[0].yaw=180;a.pos[0].z-=3;
        f.tick(a,true,200+i*16,m);nearest=std::min(nearest,distance(a.pos[0],a.pos[1]));
        assert(a.active==3);
    }
    printf("turn nearest %.2f\n",nearest);assert(nearest>30);
    assert(!g.allow(a,2500,false,true)&&g.paused);
    f.tick(a,false,2510,m);assert(a.active==1);
    assert(!g.allow(a,2520,false,false));assert(g.allow(a,2530,false,true)&&!g.paused);
    m.ground=false;f.tick(a,true,2800,m);assert(a.active==1);
    m.ground=true;f.tick(a,true,3116,m);assert(a.active==3);
    // 菜单改序与切换领队，不重启进程，不重复添加。
    Mock swap;Session sw;
    swap.load(0,15);sw.tick(swap.s,true,0,swap);
    for(U i=0;i<40;i++){
        sw.tick(swap.s,false,i*500+1,swap);
        swap.load((i+1)%4,15);sw.tick(swap.s,true,i*500+250,swap);
        assert(swap.s.active==15);
    }
    // 短暂地面抖动不触发撤队，连续离地后暂停，落地解除。
    GroundGuard air;
    assert(air.check(true,1,1)&&air.check(false,0,100)&&air.check(true,0,160));
    assert(air.check(true,15,200)&&!air.check(false,0,301)&&air.check(true,2,320));
    // 城镇剧情拍照只能排除自己拥有的跟随角色，不能误伤领队或剧情替身。
    {
        Session town;Mock field;field.load(2,15);town.tick(field.s,true,0,field);
        assert(town.stageMask(field.s)==11);
        field.s.collision=2;assert(town.stageMask(field.s)==9);
        field.s.pos[3].x+=20;assert(town.stageMask(field.s)==1);
        town.member[0].owned=false;assert(town.stageMask(field.s)==0);
        field.s.world=0;assert(!town.stageMask(field.s));
    }
    // 同次切换前后保留每个人的位置，未换的两个队友不发生显隐调用。
    Mock relay;Session r;relay.load(0,15);r.tick(relay.s,true,0,relay);
    for(U i=1;i<=40;i++){
        relay.s.pos[relay.s.leader].yaw=float(i*47%360);
        U to=i%4;Snapshot before=relay.s;
        assert(r.canChange(before,to)&&r.direct(before,to,relay));
        relay.show(to,false);
        relay.load(to,15); // 模拟真实原版清空其余三个活动位
        relay.s.pos[to]=before.pos[before.leader];
        Snapshot post=relay.s;
        // 模拟引擎接管领队位置，普通跟随逻辑仍禁止修改受控者。
        relay.allowLeader=true;
        assert(r.change(before,post,to,true,i*16,relay));
        assert(relay.s.pos[to].yaw==before.pos[before.leader].yaw);
        relay.allowLeader=false;
        r.tick(relay.s,true,i*16,relay);
        for(U k=0;k<4;k++)assert(distance(before.pos[k],relay.s.pos[k])<.01f);
        assert(relay.s.active==15&&relay.adds==3+i&&relay.removes==i);
    }
    relay.limit=0;assert(!r.direct(relay.s,1,relay));
    // 接位不搬动控制锚点，接位者和让路者分别从各自原位出发。
    for(U who=0;who<4;who++)for(U count:{3u,15u}){
        if(!(count&(1u<<who)))continue;
        Session h;Mock field;field.load(who,count);h.tick(field.s,true,0,field);
        U to=(who+1)%(count==3?2:4);Snapshot pre=field.s;
        Relay plan=h.planRelay(pre,to,field);assert(plan.active);
        field.limit=0;assert(!h.planRelay(pre,to,field).active);field.limit=1e7f;
        field.load(to,count);field.s.pos[to]=pre.pos[who];field.allowLeader=true;
        assert(h.change(pre,field.s,to,true,10,field,plan));
        assert(distance(field.s.pos[to],pre.pos[who])<.01f);
        assert(distance(plan.approach(pre.pos[who],0),pre.pos[to])<.01f);
        for(U t=0;t<=plan.duration+32;t+=8){
            float fraction=h.relay.progress(t+10);
            if(h.relay.active)assert(distance(plan.approach(pre.pos[who],fraction),plan.depart(fraction))>37);
            h.tick(field.s,true,t+10,field);
            assert(distance(field.s.pos[to],pre.pos[who])<.01f);
        }
        assert(!h.relay.active&&distance(field.s.pos[who],plan.exit)<.1f);
        Pose moving=offset(pre.pos[who],45,120);
        assert(distance(plan.approach(moving,1),moving)<.01f);
    }
    // 按实机慢走约 68 单位每秒复测。检查起落步、步态归还与持续跟随。
    for(U step:{8u,16u,33u})for(U mask:{3u,15u}){
        Session h;Mock field;field.load(0,mask);h.tick(field.s,true,0,field);
        h.pace=68;h.heading=0;
        Snapshot pre=field.s;auto plan=h.planRelay(pre,1,field);
        assert(plan.active&&plan.walking&&!plan.running&&plan.duration>=720);
        field.load(1,mask);field.s.pos[1]=pre.pos[0];field.allowLeader=true;
        assert(h.change(pre,field.s,1,true,100,field,plan));
        assert(field.actions[0]==2&&field.actions[1]==3);
        Pose lastOld=pre.pos[0],lastNew=pre.pos[1];
        float peak=0,oldPeak=0,gap=1000;
        U t=step;
        for(;t<plan.duration+step;t+=step){
            Pose lead=offset(pre.pos[0],0,.068f*t);field.s.pos[1]=lead;
            assert(h.relay.active);
            Pose incoming=plan.approach(lead,plan.progress(t));
            h.tick(field.s,true,100+t,field);
            Pose old=field.s.pos[0];
            oldPeak=std::max(oldPeak,1000*distance(old,lastOld)/step);
            peak=std::max(peak,1000*distance(incoming,lastNew)/step);
            gap=std::min(gap,distance(old,incoming));
            lastNew=incoming;lastOld=old;
        }
        printf("walk %ums mask=%u duration=%u peak=%.1f old=%.1f gap=%.1f\n",step,mask,plan.duration,peak,oldPeak,gap);
        assert(!h.relay.active&&gap>40&&peak<205&&oldPeak<135&&field.actions[1]==2);
        for(;t<6000;t+=step){
            field.s.pos[1].z=.068f*t;h.tick(field.s,true,100+t,field);
            for(U id=0;id<4;id++)if(id!=1&&(mask&(1u<<id))){
                auto& follower=h.member[id];
                assert(follower.speed<=171&&distance(follower.last,field.s.pos[1])<205);
            }
        }
    }
    // 慢走接位中途再次换人，旧角色应保留最后看到的位置。
    {
        Session h;Mock field;field.load(0,15);h.tick(field.s,true,0,field);
        h.pace=68;Snapshot pre=field.s;auto plan=h.planRelay(pre,1,field);
        field.load(1,15);field.s.pos[1]=pre.pos[0];field.allowLeader=true;
        assert(h.change(pre,field.s,1,true,10,field,plan));
        Pose visual{};assert(!h.resumePose(field.s,visual,field));
        h.relay.frames=5;h.relay.shown=plan.approach(pre.pos[0],.24f);
        assert(h.resumePose(field.s,visual,field));h.finishRelay(field.s,field);
        pre=field.s;field.load(2,15);field.s.pos[2]=pre.pos[1];
        assert(h.change(pre,field.s,2,true,210,field,{},&visual));
        assert(distance(field.s.pos[1],visual)<.01f);
    }
    // 双人及四人连续奔跑切人。采样真实时步，检查让位者前进、接位者收速和旁观者惯性。
    for(U step:{8u,16u,33u})for(U mask:{3u,15u}){
        Session h;Mock field;field.load(0,mask);h.tick(field.s,true,0,field);
        h.pace=350;h.heading=0;
        if(mask==15){
            h.member[2].speed=300;h.member[2].vz=300;h.member[2].settled=false;
            h.member[2].action=3;
        }
        Snapshot pre=field.s;Relay plan=h.planRelay(pre,1,field);
        assert(plan.active&&plan.running);
        field.load(1,mask);field.s.pos[1]=pre.pos[0];field.allowLeader=true;
        assert(h.change(pre,field.s,1,true,100,field,plan));
        assert(field.actions[0]==3&&field.actions[1]==3&&h.pace==350);
        if(mask==15)assert(h.member[2].speed==300&&!h.member[2].settled);
        Pose lastOld=pre.pos[0],lastNew=pre.pos[1];
        float gap=1000,turnMax=0;
        for(U t=step;t<plan.duration+step;t+=step){
            Pose lead=offset(pre.pos[0],0,.35f*t);
            field.s.pos[1]=lead;float frac=h.relay.progress(100+t);
            Pose incoming=h.relay.approach(lead,frac);
            incoming.yaw=h.relay.facing(incoming,lead,frac,100+t);
            h.relay.shown=incoming;h.relay.lastDraw=100+t;
            turnMax=std::max(turnMax,fabsf(yawDifference(lastNew.yaw,incoming.yaw)));
            h.tick(field.s,true,100+t,field);
            Pose old=field.s.pos[0];
            assert(old.z>lastOld.z&&field.actions[0]==3);
            assert(distance(lead,field.s.pos[1])<.01f);
            gap=std::min(gap,distance(old,incoming));lastOld=old;lastNew=incoming;
        }
        printf("relay %ums mask=%u gap=%.1f turn=%.1f\n",step,mask,gap,turnMax);
        assert(!h.relay.active&&gap>40&&turnMax<36&&distance(lastNew,field.s.pos[1])<.01f);
    }
    // 交接中断后仍能继续切人，退出探索不会沿用旧路线。
    for(bool interrupt:{false,true}){
        Session h;Mock field;field.load(0,15);h.tick(field.s,true,0,field);
        Snapshot pre=field.s;auto plan=h.planRelay(pre,1,field);assert(plan.active);
        field.load(1,15);field.s.pos[1]=pre.pos[0];field.allowLeader=true;
        assert(h.change(pre,field.s,1,true,1,field,plan));
        for(U t=1;t<=9;t++){field.s.pos[1].z+=3;h.tick(field.s,true,t*10,field);}
        assert(h.relay.active&&field.s.pos[1].z==27);
        if(interrupt){
            field.s.world=0;U writes=field.writes;h.tick(field.s,false,100,field);
            assert(!h.relay.active&&writes==field.writes);
        }else{
            h.finishRelay(field.s,field);assert(h.canChange(field.s,2));
            pre=field.s;field.load(2,15);field.s.pos[2]=pre.pos[1];
            assert(h.change(pre,field.s,2,true,100,field)&&!h.relay.active);
        }
    }
    // 领队在队友身边站定或者从侧方经过，不应触发远距离避让。
    Session calm;Mock still;still.load(0,3);calm.tick(still.s,true,0,still);
    Pose nearPoint=still.s.pos[1];
    still.s.pos[0]=offset(nearPoint,90,48);
    calm.tick(still.s,true,16,still);
    for(U i=2;i<70;i++)calm.tick(still.s,true,16*i,still);
    assert(distance(still.s.pos[1],nearPoint)<12);
    // 擦肩、背离和同向不该触发弹开。只有正面预计相交才侧移。
    for(int sample=0;sample<4;sample++){
        Member person;person.last={sample==0?43.f:0.f,0,sample==1?-48.f:48.f,0};
        if(sample==2)person.vz=300;
        Pose leader[1]{},out{};calm.heading=0;calm.pace=300;
        bool moved=calm.steer(person,person.last,leader,1,.016f,1,still,out);
        assert(moved==(sample==3));
    }
    Member resting;Pose origin[1]{};calm.pace=0;
    for(float z:{120.f,136.f,140.f,128.f,144.f}){
        resting.last={0,0,z,0};assert(calm.freeGoal(resting,{},1,origin,1).z==z);
    }
    resting.last.z=160;assert(calm.freeGoal(resting,{},1,origin,1).z!=160);
    // 领队主动走近再停，队友不应为恢复队形而后退。
    for(float gap:{24.f,38.f,55.f,70.f,86.f,120.f}){
        Session visit;Mock field;field.load(0,3);visit.tick(field.s,true,0,field);
        Pose friendPos=field.s.pos[1];
        field.s.pos[0]=offset(friendPos,90,gap);
        visit.prevLead=field.s.pos[0];
        for(U i=1;i<=120;i++)visit.tick(field.s,true,16*i,field);
        assert(distance(friendPos,field.s.pos[1])<.01f);
    }
    // 反复微动和转身不会累积成全队起跑，走远则恢复跟随。
    for(U who=0;who<4;who++){
        Mock field;field.load(who,15);Session team;team.tick(field.s,true,0,field);
        U writes=field.writes;
        for(U t=1;t<300;t++){
            field.s.pos[who]={0,0,36.f*sinf(t*.13f),float(t*4)};
            team.tick(field.s,true,t*16,field);
        }
        assert(field.writes==writes);
        for(U t=300;t<400;t++){
            field.s.pos[who].z+=5;team.tick(field.s,true,t*16,field);
        }
        for(U i=0;i<4;i++)if(i!=who)assert(field.s.pos[i].z>200);
    }
    // 单人过剧情加入队友，过场锁期间不可控制原版对象。
    Mock join;Session js;join.load(0,1);
    js.tick(join.s,false,0,join);join.s.enabled=0;join.s.mask=3;
    js.tick(join.s,false,100,join);assert(!join.writes);
    join.s.enabled=1;js.tick(join.s,true,500,join);assert(join.s.active==3);
    // 不劫持本来就在场景里的角色。
    Mock foreign;foreign.s.active=3;Session clean;
    clean.tick(foreign.s,true,1,foreign);assert(!foreign.writes);
    Path path;
    for(int i=0;i<5000;i++)assert(path.push({float(i),0,0,0}));
    assert(path.target(285,{}).x==4714);
    assert(!path.push({9000,0,0,0})&&!path.push({NAN,0,0,0}));
    // 凹口朝后：必须先远离领队，再绕过侧壁；另测无地面深沟和近距离隔墙。
    for(int kind=0;kind<4;kind++)for(U ms:{8u,16u,33u}){
        struct Maze:Mock{
            int kind=0;U probes=0;
            bool solid(Pose p){
                if(kind==0)return (fabsf(p.x)<92&&fabsf(p.z-60)<14)||
                    (fabsf(fabsf(p.x)-80)<12&&p.z>-95&&p.z<60);
                if(kind==1)return fabsf(p.x)<120&&p.z>35&&p.z<120;
                if(kind==2)return fabsf(p.x)<60&&fabsf(p.z-45)<12;
                return fabsf(p.z-45)<14;
            }
            bool wall(Pose a,Pose b){
                ++probes;
                for(int i=1;i<=8;i++)if(solid(mix(a,b,i*.125f)))return true;
                return false;
            }
            bool floor(Pose& p){++probes;p.y=0;return kind!=1||!solid(p);}
        } field;
        field.kind=kind;field.load(0,3);
        auto& snapMaze=field.s;snapMaze.pos[0]={0,0,kind==2?90.f:245.f,0};snapMaze.active=3;
        Session h;h.armed=true;h.start=snapMaze;h.prevLead=snapMaze.pos[0];h.path.push(snapMaze.pos[0]);
        auto& mate=h.member[1];mate={true,snapMaze.models[1],0,1,{},{},{}};mate.rest(snapMaze.pos[0]);
        float lowest=0;U peak=0;
        for(U now=ms;now<9000;now+=ms){
            Pose p=snapMaze.pos[1];field.probes=0;h.tick(snapMaze,true,now,field);
            peak=std::max(peak,field.probes);lowest=std::min(lowest,snapMaze.pos[1].z);
            assert(distance(p,snapMaze.pos[1])<=18.1f&&!field.wall(p,snapMaze.pos[1]));
            assert(!field.adds&&!field.removes&&snapMaze.active==3);
        }
        float gap=distance(snapMaze.pos[0],snapMaze.pos[1]);
        printf("maze %d ms=%u gap=%.1f low=%.1f probes=%u pos=%.1f,%.1f\n",kind,ms,gap,lowest,peak,snapMaze.pos[1].x,snapMaze.pos[1].z);
        if(kind!=3)assert(gap<150&&LocalSearch::pass(snapMaze.pos[1],snapMaze.pos[0],field));
        else assert(snapMaze.pos[1].z<32);
        if(kind==0)assert(lowest<-94);
    }
    // 领队已远离拐角，跨不过去的长墙必须依靠旧脚印绕到尽头，不能只追最后 80 单位。
    {
        struct LongWall:Mock{
            bool wall(Pose a,Pose b){
                return std::min(a.x,b.x)<520&&std::min(a.z,b.z)<67&&std::max(a.z,b.z)>45;
            }
        } field;
        Session h;auto& state=field.s;state.active=3;
        for(int x=0;x<=560;x+=8)h.path.push({float(x),0,0,0});
        for(int z=8;z<=240;z+=8)h.path.push({560,0,float(z),0});
        for(int x=552;x>=0;x-=8)h.path.push({float(x),0,240,0});
        state.pos[0]={0,0,240,0};h.armed=true;h.start=state;h.prevLead=state.pos[0];
        h.member[1]={true,state.models[1],0,1,{},{},{}};
        float side=0;
        for(U t=16;t<16000;t+=16){
            Pose prev=state.pos[1];h.tick(state,true,t,field);
            assert(!field.wall(prev,state.pos[1])&&distance(prev,state.pos[1])<18.1f);
            side=std::max(side,state.pos[1].x);
        }
        printf("trail: side %.1f gap %.1f\n",side,distance(state.pos[0],state.pos[1]));
        assert(side>=520&&distance(state.pos[0],state.pos[1])<150);
    }
    // 测量四人直行横向宽度、折返和原地转向，防止重新排成纵队。
    for(float width:{1000.f,48.f}){
        Mock crowd;Session team;crowd.limit=width;crowd.load(0,15);
        auto& state=crowd.s;
        float gap=1000,body=1000,span=0,farthest=0;
        for(U frame=0;frame<=600;frame++){
            state.pos[0].z=frame<=300?float(frame)*5.f:float(600-frame)*5.f;
            team.tick(state,true,frame*16,crowd);
            assert(state.active==15);
            for(int i=1;i<4;i++){
                assert(fabsf(state.pos[i].x)<=width);
                gap=std::min(gap,distance(state.pos[i],state.pos[0]));
                farthest=std::max(farthest,distance(state.pos[i],state.pos[0]));
                for(int j=1;j<i;j++){
                    body=std::min(body,distance(state.pos[i],state.pos[j]));
                    if(frame==300)span=std::max(span,fabsf(state.pos[i].x-state.pos[j].x));
                }
            }
        }
        printf("width %.0f span %.1f leader %.1f pair %.1f farthest %.1f\n",width,span,gap,body,farthest);
        for(U k=601;k<730;k++)team.tick(state,true,k*16,crowd);
        U writes=crowd.writes;
        for(U k=730;k<830;k++){
            state.pos[0].yaw+=4;team.tick(state,true,k*16,crowd);
        }
        assert(body>44&&gap>35&&farthest<210);
        if(width>100)assert(span>125);
        assert(writes==crowd.writes);
        printf("idle writes %u\n",crowd.writes-writes);
    }
    // 以相同速度跑连续直角弯，比较不同更新频率下最小距离和最大落后量。
    for(U ms:{8u,16u,33u}){
        Mock crowd;Session team;crowd.load(0,15);
        float closest=1000,furthest=0,leaderGap=1000;
        for(U t=0;t<20000;t+=ms){
            auto& a0=crowd.s.pos[0];
            a0=offset(a0,float((t/1400)%4)*90,.36f*ms);
            team.tick(crowd.s,true,t,crowd);
            for(U i=1;i<=3;i++){
                leaderGap=std::min(leaderGap,distance(a0,crowd.s.pos[i]));
                furthest=std::max(furthest,distance(a0,crowd.s.pos[i]));
                for(U j=1;j<i;j++)closest=std::min(closest,distance(crowd.s.pos[i],crowd.s.pos[j]));
            }
        }
        printf("corner %ums leader %.1f pair %.1f max %.1f\n",ms,leaderGap,closest,furthest);
        assert(leaderGap>42&&closest>44&&furthest<200);
    }
    // 无论是否连续跑动，交接期都不能无限延长。验证回绕、渐转和跨场景退出。
    for(U base:{0u,0xffffffd0u}){
        TurnGuard turn{1,2,base};
        float lastWeight=0;
        for(U t=0;t<=3200;t++){
            float gain=turn.weight(base+t);
            assert(gain>=lastWeight&&gain<=1.f&&gain-lastWeight<.009f);
            if(t<=70)assert(gain==0);
            if(t==165)assert(fabsf(gain-.5f)<.001f);
            if(t>=260)assert(gain==1.f);
            turn.update(base+t,true);assert(bool(turn.actor)==(t<260));
            lastWeight=gain;
        }
    }
    TurnGuard turn{1,2};turn.update(12,false);assert(!turn.actor&&turn.weight(12)==1);
    for(U i=0;i<4;i++){
        Member stopped;stopped.action=3;stopped.moved=100;
        assert(!stopped.idleDue(i,150));
        stopped.rest({});assert(!stopped.idleDue(i,116)&&stopped.idleDue(i,150));
    }
    // 静止换人、移动目标、连续换人和时钟回绕。
    CameraMove cam;Pose start{0,10,0,0},end{120,30,0,0};
    cam.start(1,2,start,end,100);
    assert(cam.sample(end,100).x==0&&cam.sample(end,100+cam.duration).x==120);
    Pose middle=cam.sample(end,100+cam.duration/2);
    assert(fabsf(middle.x-60)<1&&fabsf(middle.y-20)<1);
    cam.start(1,3,middle,start,0xfffffff0u);
    assert(distance(cam.sample(start,0xfffffff0u),middle)==0);
    assert(distance(cam.sample(start,600),start)==0);
    cam.start(1,2,start,end,100);
    float previousX=0;
    for(U i=0;i<=500;i++){
        Pose movingTarget=end;movingTarget.x+=i*.05f;
        auto focus=cam.sample(movingTarget,100+i);
        assert(focus.x>=previousX&&focus.x-previousX<1.f);
        previousX=focus.x;
    }
    assert(previousX==145.f);
    // 原地换人时焦点仍随移动，收尾精确落回原版目标。
    cam.start(1,2,start,start,120);cam.inPlace=true;cam.duration=165;
    Pose moving{8,11,2,0},mount{8.8f,12,2,0};
    assert(cam.blend(moving,mount,140).x==8);
    assert(distance(cam.blend(moving,mount,284),mount)<.01f);
    assert(distance(cam.blend(moving,mount,285),mount)==0);
    // 水平角度跨零、换人首帧卡顿、重复时间戳和高频速度扰动。
    assert(yawDifference(359,1)==2&&yawDifference(1,359)==-2);
    assert(yawDifference(0,360)==0);
    PanClock clockTest{0xfffffff0u};
    assert(clockTest.step(0)==16&&clockTest.step(0)==16);
    assert(clockTest.step(175)==56&&clockTest.longest==175);
    assert(clockTest.step(192)==73);
    // 更换时基不改变累计步态。原地、传送、外部动作与模型重建独立检查。
    for(U id=0;id<4;id++)for(int clip:{2,3})for(int fps:{24,30,60,120}){
        FootClock c;Pose p{};float period=clip==2?1.2f:.86f;
        for(int j=0;j<=fps;j++){
            p.x=soleSpeed(id,clip)*float(j)/float(fps);
            c.advance(123,id,clip,p,period,0);
        }
        float sec=c.seconds;
        assert(fabsf(sec-fmodf(1.f,period))<.0001f);
        assert(c.advance(123,id,clip,p,period,.5f)==sec);
        p.z+=190;assert(c.advance(123,id,clip,p,period,.3f)==.3f);
        assert(c.advance(124,id,clip,p,period,.2f)==.2f);
        assert(c.advance(124,id,1,p,period,.1f)<0&&!c.model);
    }
    // 八条校正曲线的单调性、逆算与周期闭合。阈值为动画秒。
    for(U id=0;id<4;id++)for(int clip:{2,3}){
        float prev=-1;
        for(int j=0;j<=1000;j++){
            float t=float(j)/1000,at=contactTime(id,clip,t,1);
            assert(at>prev&&at>=0&&at<=1);prev=at;
            assert(fabsf(t-distanceTime(id,clip,at,1))<.00001f);
        }
    }
    Member gait;gait.action=1;
    gait.action=gait.gait(84,1000);assert(gait.action==2);
    for(U j=1;j<100;j++)assert(gait.gait(98.f+12.f*float(j%2),1000+j*16)==2);
    gait.action=gait.gait(330,3000);assert(gait.action==3);
    assert(gait.gait(69,3080)==3&&gait.gait(210,3300)==3&&gait.gait(71,3400)==2);
    // 用非游戏宿主实际载入 DLL，验证注册、事件订阅和版本拒绝。
    auto dll=LoadLibraryW(L"..\\files\\bin\\travel.dll");assert(dll);
    auto reg=reinterpret_cast<Pal4ModRegisterV1>(GetProcAddress(dll,"pal4_mod_register_v1"));
    assert(reg&&!reg(nullptr));
    Pal4ModHostV1 h{};h.struct_size=sizeof h;h.log=report;h.subscribe=sub;
    assert(!reg(&h));h.abi_version=1;assert(reg(&h));
    Pal4ModEventV1 e{};e.event_id=PAL4_MOD_EVENT_FRAME;
    for(U p=1;p<=2;p++){e.phase=p;assert(handlers[p]&&handlers[p](nullptr,&e)==0);}
    assert(denied);FreeLibrary(dll);
    puts("PASS trail / session guards / DLL ABI / EXE rejection");
}
