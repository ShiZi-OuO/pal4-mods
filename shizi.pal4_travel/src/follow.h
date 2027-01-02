#pragma once
#include <cmath>
#include <cstdint>
#include <algorithm>
namespace travel {
using U=uint32_t;
struct Pose { float x,y,z,yaw; };
inline bool valid(Pose p){
    return fabsf(p.x)<1e7f && fabsf(p.y)<1e7f && fabsf(p.z)<1e7f && fabsf(p.yaw)<1e6f;
}
inline float distance(Pose a,Pose b){
    float x=a.x-b.x,y=a.y-b.y,z=a.z-b.z;
    return sqrtf(x*x+y*y+z*z);
}
inline Pose mix(Pose a,Pose b,float t){
    return {a.x+(b.x-a.x)*t,a.y+(b.y-a.y)*t,a.z+(b.z-a.z)*t,
        a.yaw+remainderf(b.yaw-a.yaw,360.f)*t};
}
inline Pose offset(Pose p,float angle,float radius){
    float r=angle*0.01745329252f;
    p.x+=sinf(r)*radius;p.z+=cosf(r)*radius;return p;
}
struct Snapshot {
    U manager,arena,scene,control,bound,enabled,leader,mask,active,collision,mode;
    U world,space,models[4],priority[4];
    Pose pos[4];
    bool ready()const{
        return manager && arena && scene && control && enabled==1 && leader<4 &&
            bound==manager+0xb14*leader && (mask&active&(1u<<leader)) &&
            models[leader] && mode<=2 && valid(pos[leader]);
    }
    bool same(const Snapshot& b)const{
        return manager==b.manager && arena==b.arena && scene==b.scene &&
            control==b.control && space==b.space;
    }
    // 将实际领队固定在第一位，其他人按原版优先级稳定排序，不回写战斗阵容。
    U order(U* ids)const{
        U n=1;ids[0]=leader;
        for(U i=0;i<4;i++)if(i!=leader&&(mask&(1u<<i))){
            U j=n++;
            while(j>1&&int(priority[ids[j-1]])>int(priority[i])){
                ids[j]=ids[j-1];--j;
            }
            ids[j]=i;
        }
        return n;
    }
};
// 御剑没有公开飞行状态。只在该插件启用时以原版地面探测保守判断，离地时不投放队友。
struct GroundGuard {
    bool suspended=false,checking=false;
    U since=0;
    bool check(bool found,float gap,U now){
        if(found&&fabsf(gap)<8.f){checking=false;suspended=false;return true;}
        if(!checking){since=now;checking=true;}
        if(now-since>=100)suspended=true;
        return !suspended;
    }
};
struct AutoGate {
    bool paused=false,down=false;
    // 仅按真实状态判断，菜单、交互键本身不再撤队。首个安全探索帧即可接回。
    bool allow(const Snapshot& s,U,bool cancel,bool hot){
        if(hot&&!down)paused=!paused;
        down=hot;
        return !paused&&!cancel&&s.world&&s.ready()&&s.mask!=(1u<<s.leader);
    }
};
// 记录一次轨迹，所有队员按各自队列距离取样。缺少的历史从出生落脚点平滑补齐。
struct Path {
    struct Point {Pose p;double s;};
    Point data[1024]{};
    U head=0,count=0;
    void reset(){head=count=0;}
    bool push(Pose p){
        if(!valid(p))return false;
        if(!count){data[0]={p,0};count=1;return true;}
        auto prev=data[head];float d=distance(p,prev.p);
        if(d>140||fabsf(p.y-prev.p.y)>65)return false;
        if(d>=0.35f){
            head=(head+1)%1024;count=std::min(1024u,count+1);
            data[head]={p,prev.s+d};
        }
        return true;
    }
    Pose target(float gap,Pose seed)const{
        double goal=data[head].s-gap;
        if(goal<=0)return mix(seed,data[0].p,float(1+goal/gap));
        for(U k=1;k<count;k++){
            auto& a=data[(head+1024-k)%1024];
            if(a.s>goal)continue;
            auto& b=data[(head+1025-k)%1024];
            return mix(a.p,b.p,float((goal-a.s)/(b.s-a.s)));
        }
        return data[(head+1025-count)%1024].p;
    }
};
// 镜头目标独立于角色位置。连续换人从上一帧已经显示的焦点重启缓动。
inline float yawDifference(float from,float to){
    return remainderf(to-from,360.f);
}
// 对单次卡顿限幅，同一时间的重复提交不增加进度。
struct PanClock {
    U previous=0,elapsed=0,frames=0,longest=0;
    bool submitted=false;
    U step(U now){
        U delta=now-previous;previous=now;
        if(delta){++frames;longest=std::max(longest,delta);}
        elapsed+=std::min(delta,40u);return elapsed;
    }
};
// 方向保护只覆盖换人开头，独立于焦点平移。跑动、转弯都不能续期。
struct TurnGuard {
    U camera=0,actor=0,since=0,skips=0,blends=0;
    static constexpr U hold=70,full=260;
    float weight(U now)const{
        U elapsed=now-since;
        if(!actor||elapsed>=full)return 1.f;
        if(elapsed<=hold)return 0.f;
        float t=float(elapsed-hold)/float(full-hold);
        return t*t*(3.f-2.f*t);
    }
    void update(U now,bool same){
        if(!same||now-since>=full)actor=0;
    }
};
struct CameraMove {
    Pose origin{},anchor{};
    bool inPlace=false;
    U since=0,duration=0,camera=0,actor=0;
    bool active=false;
    void start(U cam,U who,Pose source,Pose dest,U now){
        origin=source;anchor=dest;inPlace=false;since=now;camera=cam;actor=who;
        duration=U(std::clamp(260.f+distance(source,dest)*.85f,290.f,440.f));
        active=true;
    }
    // 接替时跟随实时位移，收尾 35% 平滑回到挂点，最后一帧与原生目标完全一致。
    Pose blend(Pose target,Pose native,U now)const{
        if(!duration||now-since>=duration)return native;
        float t=float(now-since)/duration;
        Pose out=sample(target,now);
        if(inPlace){
            float left=1.f-t*t*(3.f-2.f*t);
            out.x=target.x+(origin.x-anchor.x)*left;
            out.z=target.z+(origin.z-anchor.z)*left;
        }
        float k=std::clamp((t-.65f)/.35f,0.f,1.f);
        return mix(out,native,k*k*(3.f-2.f*k));
    }
    Pose sample(Pose target,U now)const{
        float t=std::min(1.f,float(now-since)/float(duration));
        return mix(origin,target,t*t*(3.f-2.f*t));
    }
};
// 按角色编号设置偏好，站位只是评分倾向，遇到障碍可以换边。
struct Preference {float wait,nearby,radius,side,brake;U idle;};
constexpr Preference style[]={
    {55,118,  0, -6,1650,108}, {48,111,-7,-13,2000,90},
    {66,128,  7, 10,1350,145}, {60,122,  4,  7,1500,120}
};
struct Member {
    bool owned=false;
    U model=0,moved=0;
    int action=0;
    Pose home{},seed{},last{};
    float speed=0;
    bool settled=false;
    float vx=0,vz=0;
    U lastGait=0;
    Pose anchor{},stopAt{};
    bool braking=false;
    void rest(Pose lead){
        settled=true;anchor=lead;braking=false;speed=vx=vz=0;
    }
    // 以实际移动速度选动作，在临界速度附近保留原步态，避免交替重播。
    bool idleDue(U id,U now)const{
        // 已经落脚时尽快收步，短时绕障仍沿用角色原来的等待时间。
        U delay=settled&&speed==0?style[id].idle/3:style[id].idle;
        return action!=1&&now-moved>=delay;
    }
    int gait(float actual,U now){
        bool running=action==3;
        int next=!settled&&actual>(running?90.f:117.f)?3:2;
        if(action!=1&&action!=0&&next!=action&&now-lastGait<155)return action;
        if(next!=action)lastGait=now;
        return next;
    }
};
// 交接路线只在当前探索场景有效。新领队的逻辑落点始终由原版控制。
struct Relay {
    U from=0,to=0,since=0,duration=0,frames=0;
    Pose origin{},incoming{},exit{},shown{};
    bool active=false,forced=false,running=false,walking=false;
    // 步行时先转向，再匀速赶上，末段减速并恢复正常走路。
    static float stride(float t){
        constexpr float ramp=.18f;
        if(t<ramp)return t*t/(2*ramp*(1-ramp));
        if(t>1-ramp)return 1-(1-t)*(1-t)/(2*ramp*(1-ramp));
        return (t-ramp*.5f)/(1-ramp);
    }
    float entryPace=0;
    U lastDraw=0;
    static float ease(float t){return t*t*(3.f-2.f*t);}
    float progress(U now)const{
        return duration?std::min(1.f,float(now-since)/float(duration)):1.f;
    }
    Pose approach(Pose lead,float t)const{
        // 继承行进位移，不等玩家停下来。接近终点时再转回玩家朝向。
        // 跑动时逐渐追上，不在接位首帧叠加最大冲刺速度。终点相对速度降至零。
        float u=walking?stride(t):(running?ease(t):t*(1.f+t*(1.f-t)));
        Pose p=mix(incoming,origin,u);
        p.x+=lead.x-origin.x;p.z+=lead.z-origin.z;p.y+=lead.y-origin.y;
        float face=arrivalAngle(incoming,origin);
        p.yaw=face+remainderf(lead.yaw-face,360.f)*std::clamp((t-.68f)/.32f,0.f,1.f);
        return p;
    }
    static float arrivalAngle(Pose a,Pose b){return atan2f(b.x-a.x,b.z-a.z)*57.29577951f;}
    Pose depart(float t)const{
        float u=walking?stride(t):(running?ease(t):ease(std::min(1.f,t*1.15f)));
        Pose p=mix(origin,exit,u);
        p.yaw=origin.yaw+yawDifference(origin.yaw,exit.yaw)*ease(std::min(1.f,t*3.f));
        return p;
    }
    Pose outgoing(Pose lead,float t)const{
        Pose p=depart(t);
        // 让位以正在行进的队伍为参照。切换后领队仍在跑，原领队也继续向前。
        if(running||walking){p.x+=lead.x-origin.x;p.z+=lead.z-origin.z;p.y+=lead.y-origin.y;}
        return p;
    }
    float facing(Pose p,Pose lead,float t,U now)const{
        float dx=p.x-shown.x,dz=p.z-shown.z;
        float dir=hypotf(dx,dz)>.16f?arrivalAngle(shown,p):shown.yaw;
        float blend=walking?ease(std::clamp((t-.77f)/.23f,0.f,1.f)):
            ease(std::clamp((t-.52f)/.48f,0.f,1.f));
        float target=dir+yawDifference(dir,lead.yaw)*blend;
        float limit=float(std::min(48u,now-lastDraw))*.78f;
        float face=shown.yaw+std::clamp(yawDifference(shown.yaw,target),-limit,limit);
        return face+yawDifference(face,lead.yaw)*ease(std::clamp((t-.8f)*5.f,0.f,1.f));
    }
};
// 每名队员只保存自己的短路线。位置单位沿用场景单位，时间为毫秒。
// 路点按逆序存放，保留转弯而不对队员坐标做任何瞬移或强制校正。
struct Detour {
    Pose points[24]{},watch{};
    U count=0,probeAt=0,watchAt=0,nextPlan=0,failures=0;
    double cursor=-1;
    bool pursuing=false;
};
struct LocalSearch {
    // 三名队员共用一张局部网格。每轮只服务一人；失败后排到其他人之后。
    static constexpr int width=29,center=width*width/2,size=width*width;
    struct Cell {float y,cost,score;short parent;bool closed;};
    Cell nodes[size]{};
    U owner=4,expanded=0;
    Pose start{},goal{};
    float step=24;
    void begin(U slot,Pose p,Pose aim,U failures){
        owner=slot;start=p;goal=aim;expanded=0;
        step=failures%3==0?24.f:(failures%3==1?16.f:30.f);
        for(auto& cell:nodes)cell.parent=-1;
        nodes[center]={p.y,0,0,center,false};
    }
    Pose point(int i)const{
        return {start.x+(i%width-width/2)*step,nodes[i].y,start.z+(i/width-width/2)*step,0};
    }
    // 每段都按不超过 12 单位的间隔取地面，碰撞查询沿整段扫描，禁止跨越断层。
    template<class E> static bool pass(Pose a,Pose b,E& e){
        float span=hypotf(b.x-a.x,b.z-a.z);
        if(!valid(a)||!valid(b)||span>200)return false;
        int n=std::max(1,int(ceilf(span/12.f)));
        Pose prev=a;
        for(int k=1;k<=n;k++){
            Pose q=mix(a,b,float(k)/n);q.y=prev.y;
            if(!e.floor(q)||fabsf(q.y-prev.y)>18||e.wall(prev,q))return false;
            prev=q;
        }
        return fabsf(prev.y-b.y)<16;
    }
    // 八邻域 A*。按地形代价规划，临时拥堵只绕行，不把移动的人永久写成墙。
    template<class E> int advance(Detour& route,const Pose* others,U total,E& e){
        for(int budget=0;budget<5;budget++){
            int at=-1;float best=1e9f;
            for(int i=0;i<size;i++){
                const Cell& c=nodes[i];
                if(c.parent>=0&&!c.closed&&c.score<best){at=i;best=c.score;}
            }
            if(at<0||++expanded>320)return -1;
            Cell& c=nodes[at];c.closed=true;
            Pose a=point(at);
            if(at!=center&&distance(a,goal)<85&&pass(a,goal,e)){
                int trace[size],length=0;
                for(int i=at;i!=center;i=nodes[i].parent)trace[length++]=i;
                route.count=std::min(24,length);
                for(U i=0;i<route.count;i++)route.points[i]=point(trace[length-route.count+i]);
                return 1;
            }
            for(int dz=-1;dz<=1;dz++)for(int dx=-1;dx<=1;dx++){
                int x=at%width+dx,z=at/width+dz;
                if((!dx&&!dz)||x<0||z<0||x>=width||z>=width)continue;
                int i=z*width+x;auto& to=nodes[i];
                float cost=c.cost+step*(dx&&dz?1.414214f:1.f);
                if(to.parent>=0&&(to.closed||to.cost<=cost))continue;
                Pose b=point(i);b.y=a.y;
                if(!e.floor(b)||fabsf(a.y-b.y)>24||!pass(a,b,e))continue;
                cost+=fabsf(a.y-b.y)*.3f;
                for(U j=1;j<total;j++)if(distance(b,others[j])<47)cost+=50;
                if(to.parent>=0&&to.cost<=cost)continue;
                to={b.y,cost,cost+distance(b,goal),short(at),false};
            }
        }
        return 0;
    }
};

struct Session {
    Detour routes[4]{};
    LocalSearch search{};
    void clearRoutes(){
        search.owner=4;
        for(auto& r:routes)r={};
    }
    // 先沿领队实际走过的路径找能到达的前方落点，找不到时搜索到附近路径的绕行段。
    template<class E> Pose navigate(Member& m,U id,Pose desired,Pose* others,U total,U now,E& e){
        Detour& r=routes[id];Pose p=m.last,lead=others[0];
        float gap=flat(p,lead);
        if(!r.pursuing){
            if(r.probeAt&&int(now-r.probeAt)<0)return desired;
            r.probeAt=now+180;
            bool distant=gap>235||fabsf(lead.y-p.y)>45;
            bool blocked=distant||(gap<=195&&!LocalSearch::pass(p,lead,e));
            if(!blocked&&gap>195){
                Pose front=mix(p,lead,150.f/gap);
                blocked=!e.floor(front)||!LocalSearch::pass(p,front,e);
            }
            if(!blocked&&gap<=195){r.watchAt=0;return desired;}
            if(!r.watchAt){r.watchAt=now;r.watch=p;}
            bool stuck=now-r.watchAt>=360&&flat(r.watch,p)<12;
            if(now-r.watchAt>=360){r.watch=p;r.watchAt=now;}
            if(!blocked&&!stuck)return desired;
            r.pursuing=true;r.probeAt=0;r.watchAt=now;r.watch=p;
        }
        if(!r.probeAt||int(now-r.probeAt)>=0){
            r.probeAt=now+140;
            if(gap<143&&fabsf(p.y-lead.y)<42&&LocalSearch::pass(p,lead,e)){
                if(search.owner==id)search.owner=4;
                r={};return desired;
            }
        }
        m.settled=m.braking=false;
        if(search.owner==id){
            int result=search.advance(r,others,total,e);
            if(!result)return p;
            search.owner=4;
            if(result<0){
                r.nextPlan=now+350+id*37;r.failures++;r.cursor=-1;
                if(r.failures==1)e.log("route: no safe path, retry");
                return p;
            }
            r.watch=p;r.watchAt=now;r.failures=0;e.log("route: local detour");
        }
        while(r.count&&flat(p,r.points[r.count-1])<5)--r.count;
        if(r.count){
            if(now-r.watchAt<420||flat(r.watch,p)>8){
                if(now-r.watchAt>=420){r.watchAt=now;r.watch=p;}
                return r.points[r.count-1];
            }
            r.count=0;r.failures++;r.cursor=-1;r.nextPlan=0;
        }
        if(r.nextPlan&&int(now-r.nextPlan)<0)return p;
        r.nextPlan=0;
        if(gap>195&&!r.failures){
            Pose toward=mix(p,lead,150.f/gap);
            if(e.floor(toward)&&LocalSearch::pass(p,toward,e)){
                r.watchAt=now;r.watch=p;r.count=1;r.points[0]=toward;
                return toward;
            }
        }
        if(gap<=195&&!r.failures&&LocalSearch::pass(p,lead,e)){
            // 领队已经近在眼前时只走到附近，下一次探测恢复自由站位。
            if(gap<100){r={};return desired;}
            r.count=1;r.points[0]=lead;r.watch=p;r.watchAt=now;return lead;
        }
        // 只测试少量分散样本，避免每帧向原版发起上千次碰撞查询。
        Pose candidate[8]{};double progress[8]{};int n=0;
        Pose aim=lead;float best=1e8f;
        for(U j=0;j<path.count;j++){
            auto& node=path.data[(path.head+1024-j)%1024];
            if(node.s<r.cursor)break;
            float d=distance(p,node.p);
            if(d<280&&fabsf(p.y-node.p.y)<95&&fabsf(d-130)<best){
                best=fabsf(d-130);aim=node.p;
            }
            if(n>=8||d>165||d<17||(n&&progress[n-1]-node.s<22))continue;
            candidate[n]=node.p;progress[n++]=node.s;
        }
        if(r.failures%2==0){
            for(int j=0;j<n;j++)if(LocalSearch::pass(p,candidate[j],e)){
                r.cursor=progress[j]+1;r.failures=0;r.points[0]=candidate[j];r.count=1;
                r.watchAt=now;r.watch=p;
                return candidate[j];
            }
        }
        if(search.owner==4){
            if(distance(p,lead)<300||r.failures%2==1)aim=lead;
            search.begin(id,p,aim,r.failures);
            e.log("route: search");
        }
        return p;
    }
    Relay relay{};
    Path path;
    Snapshot start{};
    Member member[4]{};
    Pose prevLead{};float heading=0,pace=0;
    U lastTick=0,retry[4]{};
    bool armed=false,suspended=false;
    // 只在原场景、同一领队和模型下复用落点。剧情已挪动的活动角色由原版继续管理。
    bool compatible(const Snapshot& s)const{
        return armed&&s.same(start)&&s.leader<4&&s.leader==start.leader&&
            s.models[s.leader]==start.models[s.leader]&&s.mask==start.mask;
    }
    float walkingTime=0;
    bool strolling()const{return walkingTime>=.12f&&pace>=24&&pace<=105;}
    // 只移除本轮创建且仍符合所有权条件的角色。跨场景不复用旧对象。
    template<class E> void remove(U id,const Snapshot& s,E& e,bool restore){
        Member& m=member[id];
        if(!m.owned)return;
        m.owned=false;
        if(id!=s.leader&&s.same(start)&&s.world&&s.ready()&&m.model==s.models[id]&&
           (s.active&(1u<<id))&&!(s.collision&(1u<<id))&&distance(m.last,s.pos[id])<2.f){
            e.motion(id,1);e.show(id,false);
            if(restore)e.place(id,m.home);
        }
    }
    template<class E> void stop(const Snapshot& s,E& e,bool restore){
        clearRoutes();relay={};suspended=false;if(!armed)return;
        for(U i=0;i<4;i++)remove(i,s,e,restore);
        for(auto& wait:retry)wait=0;
        path.reset();armed=false;e.log("reset: discard old trail");
    }
    static bool clear(Pose p,const Pose* used,U n,float radius){
        for(U i=0;i<n;i++)if(distance(p,used[i])<radius)return false;
        return true;
    }
    // 先试后方扇形，再绕领队逐点试探。没有可信地面时不把队友丢到悬崖下。
    template<class E> bool spawn(Pose lead,U rank,Pose* used,U n,Pose& p,E& e){
        float angle=lead.yaw+(rank==1?-110.f:rank==2?123.f:187.f);
        for(float r:{rank==3?120.f:94.f,70.f,53.f,136.f})for(int k=0;k<8;k++){
            float turn=float((k+1)/2)*(k%2?45.f:-45.f);
            p=offset(lead,angle+turn,r);
            if(!clear(p,used,n,43))continue;
            Pose mid=mix(lead,p,.5f);
            if(e.floor(mid)&&e.floor(p)&&fabsf(mid.y-p.y)<32&&!e.wall(lead,mid)&&!e.wall(mid,p))return true;
        }
        return false;
    }
    // 队员保留自己所在的一侧。移动时从一片区域选择空位，停步不再围绕原地转向的领队旋转。
    static float flat(Pose a,Pose b){return hypotf(a.x-b.x,a.z-b.z);}
    static float bearing(Pose a,Pose b){return atan2f(b.x-a.x,b.z-a.z)*57.29577951f;}
    static float segment(Pose a,Pose b,Pose c){
        float dx=b.x-a.x,dz=b.z-a.z;
        float t=((c.x-a.x)*dx+(c.z-a.z)*dz)/std::max(.001f,dx*dx+dz*dz);
        return flat(mix(a,b,std::clamp(t,0.f,1.f)),c);
    }
    Pose freeGoal(Member& m,Pose lead,U id,const Pose* other,U n){
        Pose p=m.last;
        float r=flat(p,lead);
        // 近处不追求固定半径。领队从身边经过时队友站稳，只在即将接触时侧让。
        // 重新起步要比停下时多拉开一段距离，避免领队在附近来回走时队友反复启动。
        float relative=fabsf(remainderf(bearing(lead,p)-heading,360.f));
        const auto& pref=style[id];
        // 以净位移判断离开，来回踱步不累计路程。过远则无条件追赶。
        if(m.settled){
            if(r<160 && (flat(m.anchor,lead)<pref.wait || r<pref.nearby || relative<85))return p;
            m.settled=false;
        }
        if(r<62){m.rest(lead);return p;}
        // 刹车时锁定附近落脚点，避免随着领队的细小转身重新选位。
        if(m.braking){
            if(r>150 || (pace>90 && relative>105))m.braking=false;
            else if(flat(p,m.stopAt)<1.5f || !m.speed){m.rest(lead);return p;}
            else return m.stopAt;
        }
        if(r<142 && (pace<45 || relative<86 || r<70)){
            float v=hypotf(m.vx,m.vz);
            if(v<65 || r<78){m.rest(lead);return p;}
            float extra=std::min(19.f,v*v/(2*pref.brake));
            m.stopAt=p;m.stopAt.x+=extra*m.vx/v;m.stopAt.z+=extra*m.vz/v;
            m.braking=true;return m.stopAt;
        }
        float best=1e9f;Pose selected=p;
        float drift=sinf(float(fmod(path.data[path.head].s,1884.9556)/300.)+id*2.f);
        for(float delta:{-91.f,93.f,-113.f,119.f,-140.f,146.f,172.f,-169.f}){
            float radius=83.f+pref.radius+(fabsf(delta)-90)*.38f+drift*9.f;
            Pose q=offset(lead,heading+delta+drift*8.f,radius);
            float cost=flat(q,p)+(delta*pref.side<0?fabsf(pref.side):0.f)+.46f*(fabsf(delta)-90);
            for(U k=1;k<n;k++)
                cost+=std::max(0.f,83-flat(q,other[k]))*1.6f;
            if(cost<best){best=cost;selected=q;}
        }
        return selected;
    }
    // 上下楼层分开计算。逐步检查队员占用的圆盘，并预留领队接下来一小段路。
    template<class E> bool steer(Member& m,Pose goal,Pose* other,U n,float dt,U id,E& e,Pose& next){
        Pose a=m.last,lead=other[0];
        Pose ahead=offset(lead,heading,std::min(32.f,pace*.09f));
        // 以双方相对速度计算未来短时间内的最近距离。已擦肩或同向同行时不向外推。
        float dx=a.x-lead.x,dz=a.z-lead.z;
        float vx=m.vx-(ahead.x-lead.x)/.09f,vz=m.vz-(ahead.z-lead.z)/.09f;
        float closing=-(dx*vx+dz*vz);
        float t=std::clamp(closing/std::max(1.f,vx*vx+vz*vz),0.f,.09f);
        // 只有迎面即将重叠才小步侧移，停下后允许并肩站立，不能把领队当成排斥源。
        bool yielding=pace>38 && closing>0 && hypotf(dx+vx*t,dz+vz*t)<36;
        float d=flat(a,goal);
        float wanted=yielding?std::clamp(80.f+pace*.8f,90.f,400.f):std::min(610.f,d*7.f);
        // 慢走时不因短距离空位触发高速追赶。掉队时保留小跑能力。
        if(strolling()&&!yielding&&!m.braking){
            float gap=flat(a,lead);
            wanted=std::min(wanted,gap<150?std::clamp(pace+15.f,65.f,98.f):170.f);
        }
        if(m.braking&&!yielding)wanted=std::min(m.speed,sqrtf(2.f*style[id].brake*d));
        if(yielding)m.braking=false;
        // 常规追赶留出加速过程。领队高速移动时保留速度余量，紧急让路仍走独立分支。
        if(!yielding)wanted=std::min(wanted,std::clamp(1.18f*pace+22.f,185.f,610.f));
        m.speed=std::min(wanted,m.speed+dt*1950);
        if(yielding)m.speed=wanted;
        if(!yielding&&d<1.4f){m.speed=0;return false;}
        float step=std::min(18.f,m.speed*dt);
        if(!yielding)step=std::min(step,d);
        if(step<.02f)return false;
        float dir=bearing(a,goal);
        if(yielding){
            float side=remainderf(bearing(lead,a)-heading,360.f);
            dir=heading+((fabsf(side)<1.f?(id%2?1:-1):side)>0?90.f:-90.f);
        }
        Pose candidates[12];float scores[12];U size=0;
        for(float turn:{0.f,25.f,-25.f,50.f,-50.f,75.f,-75.f,100.f,-100.f,135.f,-135.f,180.f}){
            Pose q=offset(a,dir+turn,step);
            float cost=flat(q,goal)+fabsf(turn)*step*.001f;
            bool safe=true;
            for(U j=0;j<n;j++){
                Pose o=other[j];if(fabsf(o.y-a.y)>110)continue;
                float radius=j?45.f:33.f;
                float before=flat(a,o),after=flat(q,o);
                if(segment(a,q,o)+.01f<std::min(before,radius) ||
                   (before<radius&&after<=before)){safe=false;break;}
                cost+=std::max(0.f,radius+(j?9.f:2.f)-after)*1.5f;
            }
            if(!safe)continue;
            if(yielding)cost+=std::max(0.f,28-segment(lead,ahead,q))*1.6f;
            // 在多个可行方向接近时尽量保持上一步方向。
            if(!yielding)cost+=.10f*hypotf(q.x-a.x-m.vx*dt,q.z-a.z-m.vz*dt);
            U at=size++;
            while(at&&scores[at-1]>cost){scores[at]=scores[at-1];candidates[at]=candidates[at-1];--at;}
            candidates[at]=q;scores[at]=cost;
        }
        for(U j=0;j<std::min(size,5u);j++){
            Pose q=candidates[j];
            if(!e.floor(q)||fabsf(q.y-a.y)>24||e.wall(a,q))continue;
            if(m.braking&&flat(q,goal)>=d)continue;
            q.yaw=a.yaw+std::clamp(remainderf(bearing(a,q)-a.yaw,360.f),-dt*620,dt*620);
            next=q;return true;
        }
        return false;
    }
    // 单次原版换人调用前后交接，期间不跨渲染帧。旧领队原地成为跟随者。
    bool canChange(const Snapshot& s,U to)const{
        return armed&&s.world&&s.ready()&&s.same(start)&&s.leader==start.leader&&
            s.mask==start.mask&&to<4&&to!=s.leader&&(s.active&s.mask&(1u<<to))&&
            member[to].owned&&member[to].model==s.models[to]&&
            !(s.collision&(1u<<to))&&distance(member[to].last,s.pos[to])<2;
    }
    // 只暂时排除自己创建、仍在原位的跟随者。剧情实体和碰撞对象保持不变。
    U stageMask(const Snapshot& s)const{
        U bits=0;
        for(U i=0;i<4;i++)if(canChange(s,i))bits|=1u<<i;
        return bits;
    }
    template<class E> bool direct(const Snapshot& s,U to,E& e)const{
        Pose a=s.pos[s.leader],b=s.pos[to];
        if(distance(a,b)>210||fabsf(a.y-b.y)>42)return false;
        for(int i=1;i<=4;i++){
            Pose q=mix(s.pos[s.leader],b,i*.25f);
            if(!e.floor(q)||fabsf(q.y-a.y)>18||e.wall(a,q))return false;
            a=q;
        }
        return fabsf(a.y-b.y)<4;
    }
    // 试算左右两侧的让位路径。路窄、队友挡路或地面不连续时保留原来的镜头交接。
    template<class E> Relay planRelay(const Snapshot& s,U to,E& e)const{
        Relay r{};
        if(!canChange(s,to)||!direct(s,to,e))return r;
        U from=s.leader;Pose a=s.pos[from],b=s.pos[to];
        float d=flat(a,b);
        if(d<56||d>185||fabsf(a.y-b.y)>18)return r;
        r.from=from;r.to=to;r.origin=a;r.incoming=r.shown=b;
        r.duration=U(std::clamp(d*2.65f,275.f,465.f));
        r.running=pace>105;r.walking=pace>=24&&!r.running;r.entryPace=pace;
        if(r.walking){
            // 按预计实际路程分配时间。侧向接近和从后赶上所需时间不同。
            float along=cosf(yawDifference(heading,bearing(b,a))*.01745329252f);
            float v=std::clamp(155.f-pace*along,88.f,170.f);
            r.duration=U(std::clamp(1150.f*d/v,720.f,1550.f));
        }
        if(r.running)r.duration=U(std::clamp(235.f+d*2.2f,390.f,630.f));
        float axis=bearing(a,b);
        float away=yawDifference(heading,axis)>0?-1.f:1.f;
        for(float side:{90.f,-90.f,115.f,-115.f,70.f,-70.f}){
            r.exit=offset(a,axis+side,88);r.exit.yaw=axis+side;
            if(r.running||r.walking){
                float spread=fabsf(side)==90?112.f:(fabsf(side)==115?128.f:96.f);
                float angle=heading+away*(side>0?spread:-spread);
                if(r.walking)angle=heading+away*(side>0?1.f:-1.f)*(94.f+(spread-96.f)*.45f);
                r.exit=offset(a,angle,r.walking?65.f:81.f);r.exit.yaw=heading;
            }
            Pose prev=a,arrive=b;bool safe=true;
            for(int i=1;i<=10&&safe;i++){
                float t=i*.1f;
                Pose anchor=(r.running||r.walking)?offset(a,heading,std::min(450.f,pace)*float(r.duration)*.001f*t):a;
                Pose p=r.outgoing(anchor,t),q=r.approach(anchor,t);
                if(!e.floor(p)||!e.floor(q)||fabsf(p.y-prev.y)>9||fabsf(q.y-arrive.y)>9||
                   e.wall(prev,p)||e.wall(arrive,q)||flat(p,q)<42){safe=false;break;}
                for(U j=0;j<4;j++)if(j!=to&&j!=from&&(s.active&(1u<<j))&&
                    (flat(p,s.pos[j])<43||flat(q,s.pos[j])<43))safe=false;
                prev=p;arrive=q;
            }
            if(safe){if(!r.running&&!r.walking)r.exit.y=prev.y;r.active=true;return r;}
        }
        return {};
    }
    // 慢走接位尚未结束又切人，上一位从最后实际显示的位置退出，不突然跳回控制点。
    template<class E> bool resumePose(const Snapshot& s,Pose& out,E& e)const{
        if(!relay.active||!relay.walking||!relay.frames||s.leader!=relay.to||
           !s.same(start)||s.models[s.leader]!=start.models[s.leader])return false;
        Pose p=relay.shown;
        if(!valid(p)||!e.floor(p)||fabsf(p.y-relay.shown.y)>5)return false;
        for(U i=0;i<4;i++)if(i!=s.leader&&(s.active&(1u<<i))&&flat(p,s.pos[i])<38)return false;
        out=p;return true;
    }
    template<class E> bool change(const Snapshot& before,const Snapshot& after,U to,bool followCamera,U now,E& e,Relay plan={},const Pose* resumed=nullptr){
        U from=before.leader;
        if(!after.same(before)||!after.world||!after.ready()||after.leader!=to||
           after.mask!=before.mask||after.models[from]!=before.models[from]||
           after.models[to]!=before.models[to]||(after.active&(1u<<from))||
           (after.collision&(1u<<from)))return false;
        // 原版换人会清四槽活动位。旁观队员仍在场，只恢复活动位，禁止移除再添加。
        for(U i=0;i<4;i++){
            if(i==from||i==to||!member[i].owned||member[i].model!=after.models[i])continue;
            U bit=1u<<i;
            if((before.active&bit)&&!(after.active&bit)&&distance(before.pos[i],after.pos[i])<1.f)
                e.reactivate(i);
        }
        // 镜头交给游戏原有的控制绑定。遇到不可跨越的高差或墙体时，两人快速交换位置。
        Pose old=before.pos[from],chosen=before.pos[to];
        // 保留控制方向，不能把跟随者追赶时的转向带给玩家。
        relay={};
        if(plan.active&&plan.from==from&&plan.to==to&&distance(after.pos[to],old)<3){
            relay=plan;relay.lastDraw=relay.since=now;chosen=old;
        }else if(!followCamera){old=chosen;chosen=after.pos[to];}
        if(resumed&&followCamera&&!relay.active)old=*resumed;
        chosen.yaw=before.pos[from].yaw;
        e.place(to,chosen);
        member[to]={};
        e.place(from,old);e.show(from,true);e.motion(from,relay.walking?2:(relay.active?3:1));
        member[from]={true,after.models[from],now,1,before.pos[from],old,old};
        clearRoutes();start=after;lastTick=now;prevLead=chosen;
        // 交接成功时控制点不变，无需重置旁观者的步态、速度和拐角历史。
        if(!relay.active){
            for(auto& m:member)if(m.owned)m.rest(chosen);
            heading=prevLead.yaw;pace=0;path.reset();path.push(prevLead);
        }
        if(relay.active){
            member[from].action=relay.walking?2:3;
            // 原版绑定可能切回待机。接位开始时只提交一次跑步，后续输入仍归原版。
            e.motion(to,3);relay.forced=true;
        }
        return true;
    }
    template<class E> void finishRelay(const Snapshot& s,E& e){
        if(!relay.active)return;
        if(relay.walking&&relay.forced&&s.world&&s.ready()&&s.same(start)&&s.leader==relay.to&&
           s.models[s.leader]==start.models[s.leader]&&flat(s.pos[s.leader],relay.origin)>=1.f&&pace<=105)
            e.motion(s.leader,pace<18?1:2);
        if(relay.forced&&s.world&&s.ready()&&s.same(start)&&s.leader==relay.to&&
           s.models[s.leader]==start.models[s.leader]&&flat(s.pos[s.leader],relay.origin)<1.f)
            e.motion(s.leader,1);
        relay={};
    }
    // 剧情收尾只接回自己原来持有、同模型且已站定的伙伴。不得接管剧情新建或带碰撞的实体。
    U reclaim(const Snapshot& s,const Snapshot& previous){
        if(!suspended||!s.world||!s.ready()||!compatible(s)||!s.same(previous)||
           !previous.ready()||previous.leader!=s.leader||distance(prevLead,s.pos[s.leader])>140)return 0;
        U bits=0;
        for(U i=0;i<4;i++){
            auto& m=member[i];U bit=1u<<i;
            if(i==s.leader||!m.owned||!(s.mask&s.active&previous.active&bit)||
               ((s.collision|previous.collision)&bit)||m.model!=s.models[i]||
               previous.models[i]!=m.model||!valid(s.pos[i])||!valid(previous.pos[i])||
               distance(previous.pos[i],s.pos[i])>.5f||distance(s.pos[i],s.pos[s.leader])>240)continue;
            m.seed=m.last=s.pos[i];bits|=bit;
        }
        return bits;
    }
    template<class E> void tick(const Snapshot& s,bool allow,U now,E& e){
        if(relay.active&&(!allow||!s.world||!s.ready()||!s.same(start)||s.mask!=start.mask||
           s.leader!=relay.to||s.models[relay.to]!=start.models[relay.to]||
           s.models[relay.from]!=start.models[relay.from]))finishRelay(s,e);
        // 锁定或切出探索时不向原版场景写入。下次回到探索再核对对象。
        if(!s.world||!s.ready()){
            if(armed){
                if(!s.scene||!s.same(start))stop(s,e,false);
                else if(!suspended){clearRoutes();suspended=true;e.log("hold: keep party without writes");}
            }
            return;
        }
        if(!allow){stop(s,e,path.count!=0);return;}
        if(armed&&(!compatible(s)||!path.count))stop(s,e,false);
        Pose lead=s.pos[s.leader];
        if(search.owner<4){
            U i=search.owner;
            if(!member[i].owned||s.models[i]!=member[i].model||!(s.active&(1u<<i))||
               (s.collision&(1u<<i))||distance(s.pos[i],member[i].last)>2.f)clearRoutes();
        }
        U restored=0;
        if(suspended){
            suspended=false;lastTick=now;pace=walkingTime=0;
            if(distance(lead,prevLead)>140||fabsf(lead.y-prevLead.y)>65)stop(s,e,false);
            else{
                // 暂停时长不计入步速。原版清除活动位时，先试原站位，再由正常生成逻辑寻找安全落点。
                Pose occupied[4]={lead};U count=1;
                for(U i=0;i<4;i++)if(i!=s.leader&&(s.active&(1u<<i)))occupied[count++]=s.pos[i];
                for(U i=0;i<4;i++){
                    auto& m=member[i];U bit=1u<<i;retry[i]=0;
                    if(!m.owned)continue;
                    if(m.model!=s.models[i]||(s.collision&bit)||!valid(s.pos[i])){m.owned=false;continue;}
                    if(s.active&bit){
                        if(distance(m.last,s.pos[i])>=2.f){m.owned=false;continue;}
                    }else{
                        Pose p=m.last;
                        if(!clear(p,occupied,count,43)||flat(p,lead)>200||!e.floor(p)||
                           fabsf(p.y-m.last.y)>12||e.wall(lead,p)){m.owned=false;continue;}
                        e.place(i,p);e.show(i,true);occupied[count++]=p;restored|=bit;m.last=p;m.action=0;
                    }
                    m.rest(lead);m.moved=now;
                    if(m.action!=1){e.motion(i,1);m.action=1;}
                }
                prevLead=lead;e.log("resume: same scene");
            }
        }
        if(!path.push(lead)){stop(s,e,false);path.push(lead);}
        if(!armed){armed=true;start=s;lastTick=now;prevLead=lead;heading=lead.yaw;pace=0;walkingTime=0;e.log("auto: bind party");}
        float dt=float(std::min(100u,now-lastTick))*.001f;lastTick=now;
        if(dt>0){
            float moved=flat(prevLead,lead);
            pace+=(std::min(700.f,moved/dt)-pace)*std::min(1.f,dt*12.f);
            if(moved>.05f)heading+=remainderf(bearing(prevLead,lead)-heading,360.f)*std::min(1.f,dt*15.f);
        }
        walkingTime=pace>=24&&pace<=105?std::min(.5f,walkingTime+dt):0;
        prevLead=lead;
        U ids[4],count=s.order(ids);
        Pose used[4]={lead};U n=1;
        for(U rank=1;rank<count;rank++){
            U id=ids[rank],bit=1u<<id;
            auto& m=member[id];
            if(restored&bit){used[n++]=m.last;continue;}
            if(m.owned&&(m.model!=s.models[id]||!(s.active&bit)||distance(s.pos[id],m.last)>2.f))
                m.owned=false;
            if(relay.active&&id==relay.from&&(!m.owned||(s.collision&bit)))finishRelay(s,e);
            if(!s.models[id]||s.models[id]==s.models[s.leader]||!valid(s.pos[id])||
               (s.collision&bit)||(!m.owned&&(s.active&bit)))continue;
            if(!m.owned){
                if(retry[id]&&int(now-retry[id])<0)continue;
                Pose p{};
                // 同帧复位的队友和原版已显示角色也占据落点，避免首帧叠人。
                Pose busy[4];U taken=0;
                for(U k=0;k<n;k++)busy[taken++]=used[k];
                for(U k=1;k<count;k++){
                    U j=ids[k];if(j==id)continue;
                    Pose q=(restored&(1u<<j))?member[j].last:s.pos[j];
                    if(((restored|s.active)&(1u<<j))&&taken<4&&clear(q,busy,taken,2))busy[taken++]=q;
                }
                if(!spawn(lead,rank,busy,taken,p,e)){
                    if(!retry[id])e.log("floor: waiting for suitable ground or trail");
                    retry[id]=now+300;
                    // 出口狭窄时在最近的转角周围重新选位，不按队列编号拉成长队。
                    if(path.data[path.head].s<78.f)continue;
                    Pose bend=path.target(78.f,lead);
                    if(!spawn(bend,rank,busy,taken,p,e))continue;
                }
                retry[id]=0;
                routes[id]={};m={true,s.models[id],now,1,s.pos[id],p,p};
                m.rest(lead);e.place(id,p);e.show(id,true);e.motion(id,1);
                used[n++]=p;continue;
            }
            // 同时保留尚未更新的玩家位置，防止按队列顺序更新时后排被挤穿。
            Pose others[4];U total=0;
            for(U k=0;k<n;k++)others[total++]=used[k];
            for(U k=rank+1;k<count;k++){
                U j=ids[k];
                if((s.active&(1u<<j))&&valid(s.pos[j]))others[total++]=s.pos[j];
            }
            if(relay.active&&id==relay.from){
                float t=relay.progress(now);Pose q=relay.outgoing(lead,t);
                bool clearStep=flat(m.last,q)<32&&e.floor(q)&&fabsf(q.y-m.last.y)<15&&!e.wall(m.last,q);
                for(U j=1;j<total;j++)if(flat(q,others[j])<38)clearStep=false;
                if(clearStep){
                    if(flat(m.last,q)>.02f&&dt>0){
                        m.vx=(q.x-m.last.x)/dt;m.vz=(q.z-m.last.z)/dt;
                        m.speed=hypotf(m.vx,m.vz);
                        float face=bearing(m.last,q);
                        q.yaw=m.last.yaw+std::clamp(yawDifference(m.last.yaw,face),-dt*640,dt*640);
                        e.place(id,q);m.last=q;m.moved=now;
                    }
                    if(t<1){
                        if(!relay.running&&!relay.walking&&t>=.87f&&m.action!=1){e.motion(id,1);m.action=1;}
                        used[n++]=m.last;continue;
                    }
                }
                if(clearStep&&((relay.running&&pace>90)||(relay.walking&&pace>=24))){
                    m.settled=false;finishRelay(s,e);used[n++]=m.last;continue;
                }
                m.rest(lead);finishRelay(s,e);
            }
            Pose goal=freeGoal(m,lead,id,others,total),next{};
            // 落后太远时向最近的拐角靠拢，追上后恢复分散，不按队列分配固定间距。
            if(flat(m.last,lead)>185&&path.data[path.head].s>80)
                goal=path.target(80.f,m.seed);
            if(dt>0)goal=navigate(m,id,goal,others,total,now,e);
            if(steer(m,goal,others,total,dt,id,e,next)){
                m.vx=(next.x-m.last.x)/dt;m.vz=(next.z-m.last.z)/dt;
                e.place(id,next);m.last=next;m.moved=now;
                float actual=hypotf(m.vx,m.vz);
                int act=strolling()?(actual>(m.action==3?106.f:131.f)?3:2):m.gait(actual,now);
                if(m.action!=act){e.motion(id,act);m.action=act;}
            }
            else if(m.braking&&dt>0)m.rest(lead);
            if(now!=m.moved){m.vx=0;m.vz=0;}
            if(m.idleDue(id,now)){e.motion(id,1);m.action=1;}
            used[n++]=m.last;
        }
    }
};
}
