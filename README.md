# 星辉 · XingLight 个人主页

这是为 GitHub 用户 `xinglight7` 制作的响应式个人主页，不依赖框架和外部 CDN。

预计发布地址：

```text
https://xinglight7.github.io
```

## 本地预览

在项目目录运行：

```bash
python -m http.server 8000
```

然后打开：

```text
http://localhost:8000
```

也可以直接双击 `index.html` 预览，但使用本地 HTTP 服务更接近 GitHub Pages。

## 修改个人信息

个人信息已经集中在 `config.js`，以后需要修改时直接编辑：

- 姓名、用户名和简介
- GitHub、个人网站和邮箱
- 所在地、当前动态和学习方向
- 技能列表
- 项目列表
- 最近动态

当前头像使用 `assets/avatar.jpg`。更换头像时，把新图片放进
`assets/`，然后修改 `config.js` 中的：

```js
avatar: "assets/my-avatar.jpg",
```

## 发布到 GitHub Pages

### 方式一：用户名主页

1. 在 GitHub 新建公开仓库，仓库名填写：

   ```text
   xinglight7.github.io
   ```

2. 上传本文件夹中的所有文件。
3. 打开仓库 `Settings → Pages`。
4. Source 选择 `Deploy from a branch`。
5. Branch 选择 `main`，目录选择 `/ (root)`，保存。
6. 等待 GitHub Pages 部署完成。

部署后访问：

```text
https://xinglight7.github.io
```

### 方式二：普通项目页面

上传到任意公开仓库后，在 `Settings → Pages` 中选择：

```text
Branch: main
Folder: / (root)
```

地址通常为：

```text
https://xinglight7.github.io/仓库名/
```

## 文件结构

```text
GitHub-Profile-Site/
├── index.html
├── 404.html
├── config.js
├── README.md
└── assets/
    ├── app.js
    ├── avatar.jpg
    ├── avatar.svg
    ├── favicon.svg
    └── style.css
```

所有动画、图标和样式均包含在项目中，不需要安装依赖。
