# PAL4 Mods (PAL4Plus / PAL4Mods 原生插件)

由 **ShiZi-OuO** 维护的《仙剑奇侠传四》PAL4Plus 原生 MOD 发布仓库（基于 PAL4Plus MOD SDK v0.3.2，Win32 x86 C ABI，P-256/SHA-256 签名）。

## MOD 列表

### 1. 四档战斗倍速（`shizi.combat_speed`）
- **当前版本**：`2.0.0`
- **功能**：战斗内支持 `1x / 1.5x / 2x / 3x` 四档倍速平滑切换。
  - 键盘 `F8` 向后循环切换；手柄 `LB` 降档、`RB` 升档（非战斗不拦截）。
  - 切换时弹出 2 秒游戏原生顶部提示条。
  - 支持在 PAL4Mods 面板实时调整默认倍速、提示条与手柄开关。
  - 自动输出 `pal4_speed_mod.log` 排查日志。
  - 仅 Hook `CombatScene::Update` 入口（RVA `1617872`, 6 bytes），与四人出战 MOD 零区间冲突，可直接共存。
- **更新清单（HTTPS）**：
  `https://raw.githubusercontent.com/ShiZi-OuO/pal4-mods/main/feeds/shizi.combat_speed/update.json`

### 2. 四人出战（3人/4人自由切换）（`shizi.four_party`）
- **当前版本**：`2.0.0`
- **功能**：支持云天河、韩菱纱、柳梦璃、慕容紫英 4 人同屏参战（弧形站位、完整底部第 4 人原生状态卡与正/负面状态图标、顶部 ATB 行动条同步）。
  - 支持通过 PAL4Mods 面板、游戏内「队列」界面按钮、键盘 `F10` 或手柄 `Y` 键随时在 3 人 / 4 人之间自由切换。
  - 附带 Windows 10/11 下 `dlmalloc` 地图加载防闪退修复。
  - 自动输出 `pal4_4party_mod.log` 排查日志。
  - 声明与内置版 `pal4plus.four_party` 互斥，请勿同时启用。
- **更新清单（HTTPS）**：
  `https://raw.githubusercontent.com/ShiZi-OuO/pal4-mods/main/feeds/shizi.four_party/update.json`

## 签名公钥

```text
3b6540add9357a8a09267be33abe4a82b80fcc58cb47e2c8e72c9bef927bbfc0c7b6b320b3fcd9694b8a561476e4920dcde240c1eb91d6581c3fb3786108ef2c
```

## 许可

本项目源码采用 [MIT License](LICENSE) 开源分发，不包含任何游戏原始版权资源。
