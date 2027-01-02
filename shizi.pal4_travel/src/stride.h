#pragma once
#include "follow.h"
namespace travel {
// 固定侧机位按接地段鞋底后移距离估算。单位为游戏坐标单位/动画秒，按天河、菱纱、梦璃、紫英排列。
inline float soleSpeed(U id,int clip){
    constexpr float walk[]={44,34,35,44},runSpeed[]={155,247,148,146};
    return clip==2?walk[id]:runSpeed[id];
}
// 按双脚接地的快慢微调周期内的播放进度，首尾位移保持一致。
// x 为归一化周期，两个正弦项分别修正左右不对称和每半周期的支撑段。
// 系数绝对值之和小于 1，进度单调，过零时不会倒放或闪回。
inline float contactTime(U id,int action,float t,float period){
    if(id>3||!(period>.05f)||!(t>=0&&t<period)||(action!=2&&action!=3))return t;
    struct Curve{float a,b,center;};
    constexpr Curve jog[]={{-.18f,-.18f,-.035f},{.14f,.03f,.04f},{.06f,0,.05f},{-.06f,.13f,.03f}};
    constexpr Curve walk[]={{0,-.18f,.14f},{0,.09f,.38f},{-.08f,-.03f,.41f},{0,-.16f,.13f}};
    auto c=action==2?walk[id]:jog[id];
    constexpr float tau=6.28318530718f;
    float angle=tau*(t/period-c.center),zero=-tau*c.center;
    float delta=c.a*(sinf(angle)-sinf(zero))+.5f*c.b*(sinf(2*angle)-sinf(2*zero));
    return std::clamp(t+period*delta/tau,0.f,period*.999999f);
}
// 新绑定时逆算原版当前姿态，避免第一帧再次应用触地校正而跳相。
inline float distanceTime(U id,int clip,float native,float duration){
    float lo=0,hi=duration;
    for(int j=0;j<17;j++){
        float mid=.5f*(lo+hi);
        if(contactTime(id,clip,mid,duration)<native)lo=mid;else hi=mid;
    }
    return (lo+hi)*.5f;
}
// 位移取实际显示的水平距离。跨场景或模型替换后重新绑定，不把传送折算成步数。
struct FootClock {
    U model=0;
    Pose last{};
    float seconds=0;
    int clip=0;
    float advance(U key,U id,int action,Pose p,float duration,float nativeTime){
        float d=hypotf(last.x-p.x,last.z-p.z);
        if(!key||id>=4||!valid(p)||!(duration>.05f&&duration<10.f)||(action!=2&&action!=3)){
            *this={};return -1.f;
        }
        if(model!=key||!clip||d>52.f){
            seconds=(nativeTime>=0&&nativeTime<duration)?nativeTime:0;
        }else{
            // 走跑切换时保留左右脚所属半周期。短滞帧避免一次跳过整段支撑期。
            if(clip!=action)seconds=fmodf(seconds/period,1.f)*duration;
            seconds=fmodf(seconds+std::min(duration*.22f,d/soleSpeed(id,action)),duration);
        }
        model=key;last=p;period=duration;clip=action;return seconds;
    }
    float period=1;
};
}
