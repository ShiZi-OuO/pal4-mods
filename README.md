# PAL4 Mods (PAL4Plus / PAL4Mods 原生插件)

由 **ShiZi-OuO** 维护的《仙剑奇侠传四》PAL4Plus 原生 MOD 发布仓库（基于 PAL4Plus MOD SDK v0.3.2，Win32 x86 C ABI，P-256/SHA-256 签名）。

**仙剑四·与你同行 0.3.8**　[介绍与安装](shizi.pal4_travel/README.md) · [加速下载](https://gh-proxy.org/https://raw.githubusercontent.com/ShiZi-OuO/pal4-mods/main/offline/shizi.pal4_travel-0.3.8.p4mod.zip) · [备用下载](https://gh-proxy.com/https://raw.githubusercontent.com/ShiZi-OuO/pal4-mods/main/offline/shizi.pal4_travel-0.3.8.p4mod.zip) · [Gitee 下载](https://gitee.com/ShiZi_OuO/pal4-mods/raw/main/offline/shizi.pal4_travel-0.3.8.p4mod.zip) · [GitHub 预发布](https://github.com/ShiZi-OuO/pal4-mods/releases/tag/v0.3.8)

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
- **当前版本**：`2.0.3`
- **功能**：支持云天河、韩菱纱、柳梦璃、慕容紫英 4 人同屏参战（弧形站位、完整底部第 4 人原生状态卡与正/负面状态图标、顶部 ATB 行动条同步）。
  - 战斗外可在「队列」界面点击按钮或按手柄 `Y` 切换人数。PAL4Mods 面板和 `F10` 在战斗中也可使用，下场战斗生效。
  - 附带 Windows 10/11 下 `dlmalloc` 地图加载防闪退修复。
  - 自动输出 `pal4_4party_mod.log` 排查日志。
  - 声明与内置版 `pal4plus.four_party` 互斥，请勿同时启用。
- **更新清单（HTTPS）**：
  `https://gitee.com/ShiZi_OuO/pal4-mods/raw/main/feeds/shizi.four_party/update.json`

### 3. 仙剑四·仙三战斗重制（`shizi.pal3_battle_demo`）

**[直接下载 1.2.4 完整包](https://gh-proxy.org/https://github.com/ShiZi-OuO/pal4-mods/releases/download/v1.2.4/shizi.pal3_battle_demo-1.2.4.p4mod.zip)** · [备用加速下载](https://gh-proxy.com/https://github.com/ShiZi-OuO/pal4-mods/releases/download/v1.2.4/shizi.pal3_battle_demo-1.2.4.p4mod.zip) · [GitHub 原始下载](https://github.com/ShiZi-OuO/pal4-mods/releases/download/v1.2.4/shizi.pal3_battle_demo-1.2.4.p4mod.zip) · [版本说明](https://github.com/ShiZi-OuO/pal4-mods/releases/tag/v1.2.4)

下载后不用解压，在 PAL4Mods 里选「本地导入」，选择 `shizi.pal3_battle_demo-1.2.4.p4mod.zip`。请勿下载仓库源码作为安装包。

**已有旧版** 可以直接在 PAL4Mods 里检查更新。[默认更新清单](https://gitee.com/ShiZi_OuO/pal4-mods/raw/main/feeds/shizi.pal3_battle_demo/update.json)由 Gitee 提供，整包通过第三方 GH-Proxy 加速。启动器会验证作者签名和文件完整性。

**如果读取清单失败**，请在 PAL4Mods 的「网络安装」里粘贴下面一行，点击「读取作者链接」。这条线路的清单和安装包都走加速，玩家无需直连 Gitee 或 GitHub。

```text
https://gh-proxy.org/https://raw.githubusercontent.com/ShiZi-OuO/pal4-mods/main/feeds/shizi.pal3_battle_demo/cdn/update.json
```

若这条线路不可用，可改用 [备用加速清单](https://gh-proxy.com/https://raw.githubusercontent.com/ShiZi-OuO/pal4-mods/main/feeds/shizi.pal3_battle_demo/accelerated/update.json)、[GitHub 原站清单](https://raw.githubusercontent.com/ShiZi-OuO/pal4-mods/main/feeds/shizi.pal3_battle_demo/update.json) 或在 QQ 群 722274897 的群文件中查找整包。

适用于《仙剑奇侠传四》PC 原版 RW 1.1。退出游戏并备份存档和设置，停用独立四人出战和战斗重制测试版。普通宽屏、高清宽屏、官方宽屏只选一种。

- 仙三式行动条、四人出战、五灵换位、合击与双人仙术连携。
- 四位主角新增「羿射九日」「千影碎虚」「幻瞑千蝶曲」「万剑归宗」。五系仙术各增加第七格，保留原有六格。
- 1.2.4 使用独立战斗界面资源包，调整不同分辨率下的操作栏、合击按钮及点击位置。
- 修复战斗中「术」子菜单一闪即关、仙术修炼页按钮失灵、天河八招背景错位。五系第七格改用角色原版施法动作，调整扶摇九天出手时序。

**1.1.5 玩家还可以离线升级**。从 [Gitee 下载升级助手](https://gitee.com/ShiZi_OuO/pal4-mods/raw/main/offline/PAL4-Battle-1.1.5-to-1.2.4.zip)（约 5.3 MB）。解压后运行 Upgrade.exe，选择已安装正式版 1.1.5 的 PAL4.exe、1.1.5 原始整包或[七个旧版分卷](https://gitee.com/ShiZi_OuO/pal4-mods/releases/tag/v1.1.5)中的 .001。按提示把生成的 ZIP 本地导入。助手不联网，附源码，无 Windows 代码签名。生成包的压缩方式不同，包内文件和作者签名与正式版一致。

## 签名公钥

```text
3b6540add9357a8a09267be33abe4a82b80fcc58cb47e2c8e72c9bef927bbfc0c7b6b320b3fcd9694b8a561476e4920dcde240c1eb91d6581c3fb3786108ef2c
```

## 鸣谢

《仙剑4·仙3战斗重制》能走到今天，离不开许多朋友的支持与帮助。特别感谢以下几位朋友。

- 感谢 **Slowking** 大佬提供 ChatGPT Pro 账号，支持我持续开发和打磨这个项目。
- 感谢 **北风7p** 大佬提供 PAL4Plus 启动器，让大家能方便地安装和使用这款 MOD。
- 感谢 **CV 慕容承羿** 参与实机测试，帮我发现问题，也在开发过程中给了我许多帮助。

也感谢每一位参与测试、反馈问题、提出建议和默默支持我的朋友。哪怕只是发来一张截图、一段录像，或是告诉我哪一处玩起来不顺手，都帮我把这款 MOD 做得更好。谢谢大家！

## 许可

本项目源码采用 [MIT License](LICENSE) 开源分发，不包含任何游戏原始版权资源。
