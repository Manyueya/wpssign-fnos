#!/bin/bash
# 打包 wpssign 为飞牛 fnOS fpk 安装包（含发布前自动门禁校验）
# 用法: ./build.sh
set -euo pipefail

export COPYFILE_DISABLE=1

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APPNAME="wpssign"
OUT="${APP_DIR}/../${APPNAME}.fpk"
STAGE="$(mktemp -d)"
trap 'rm -rf "${STAGE}"' EXIT

echo "==> [1/5] 校验脚本语法与元数据门禁"
for script in "${APP_DIR}"/cmd/*; do
    bash -n "${script}"
done

python3 - "${APP_DIR}" <<'PY'
import json, os, re, struct, sys

app_dir = sys.argv[1]
errors = []

def check_json(rel):
    p = os.path.join(app_dir, rel)
    if not os.path.isfile(p):
        errors.append(f"缺少文件: {rel}")
        return None
    try:
        with open(p, encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        errors.append(f"JSON 语法错误 ({rel}): {e}")
        return None

def check_png(rel, expected_size):
    p = os.path.join(app_dir, rel)
    if not os.path.isfile(p):
        errors.append(f"缺少图标: {rel}")
        return None
    data = open(p, "rb").read()
    if len(data) < 26 or data[:8] != b"\x89PNG\r\n\x1a\n" or data[12:16] != b"IHDR":
        errors.append(f"非法 PNG 格式: {rel}")
        return None
    w, h = struct.unpack(">II", data[16:24])
    color_type = data[25]
    if (w, h) != expected_size:
        errors.append(f"图标尺寸不符 ({rel}): 实际 {w}x{h}，期望 {expected_size[0]}x{expected_size[1]}")
    if color_type not in (6, 2, 3):
        errors.append(f"图标色彩类型异常 ({rel}): color_type={color_type}")
    if len(data) > 1024 * 1024:
        errors.append(f"图标超过 1024KB 限制 ({rel}): {len(data)} bytes")
    if b"sRGB" not in data:
        errors.append(f"图标缺少标准 sRGB 色彩空间标识 ({rel})")
    return data

# 1. JSON 文件校验（config/ 仅保留在外层根目录，与官方 fnpack 1.3.4 规范一致，避免 app.tgz 重复条目）
wiz_install = check_json("wizard/install")
wiz_config = check_json("wizard/config")
wiz_upgrade = check_json("wizard/upgrade")
wiz_uninstall = check_json("wizard/uninstall")
priv_out = check_json("config/privilege")
res_out = check_json("config/resource")
ui_cfg = check_json("app/ui/config")

if os.path.exists(os.path.join(app_dir, "app/config")):
    errors.append("存在冗余目录 app/config（官方 fnpack 会自动将外层 config/ 打入 app.tgz，重复放置会导致归档条目重复）")
if res_out != {}:
    errors.append(f"外层 config/resource 必须为 {{}}，实际: {res_out}")
if (priv_out or {}).get("defaults", {}).get("run-as") != "package":
    errors.append("外层 config/privilege 未声明 run-as: package")
for wname, wobj in (
    ("wizard/install", wiz_install),
    ("wizard/config", wiz_config),
    ("wizard/upgrade", wiz_upgrade),
    ("wizard/uninstall", wiz_uninstall),
):
    if not isinstance(wobj, list) or not wobj:
        errors.append(f"{wname} 必须为非空 JSON 数组")

# 2. manifest 与 server.py 版本一致性校验
manifest_path = os.path.join(app_dir, "manifest")
kv = {}
with open(manifest_path, encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line or line.startswith(";") or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        kv[k.strip()] = v.strip()

for req_key in ("appname", "version", "display_name", "desc", "platform",
                "maintainer", "distributor", "service_port", "desktop_uidir",
                "desktop_applaunchname", "checksum"):
    if not kv.get(req_key):
        errors.append(f"manifest 缺少必填字段: {req_key}")

server_py = open(os.path.join(app_dir, "app/server.py"), encoding="utf-8").read()
m_ver = re.search(r'^\s*APP_VERSION\s*=\s*["\']([^"\']+)["\']', server_py, re.M)
if not m_ver:
    errors.append("app/server.py 未定义 APP_VERSION")
elif m_ver.group(1) != kv.get("version"):
    errors.append(f"版本号不一致: manifest={kv.get('version')} vs server.py={m_ver.group(1)}")

# 3. app/ui/config、wizard_port 与 manifest 对齐校验
entry = ((ui_cfg or {}).get(".url") or {}).get(kv.get("desktop_applaunchname", ""))
if not isinstance(entry, dict):
    errors.append("app/ui/config 缺少与 desktop_applaunchname 匹配的入口声明")
else:
    title = str(entry.get("title") or "")
    if not title or "{" in title:
        errors.append(f"app/ui/config title 必须为字面量: {title!r}")
    ui_port = str(entry.get("port") or "")
    svc_port = str(kv.get("service_port") or "")
    if ui_port not in (svc_port, "${wizard_port}"):
        errors.append(f"端口配置不合法: ui/config={ui_port!r}（期望 '{svc_port}' 或 '${{wizard_port}}'）")
    if entry.get("allUsers") is not False:
        errors.append("app/ui/config 的 allUsers 应设为 false（仅管理员可见）")

for wname, wobj in (("wizard/install", wiz_install), ("wizard/config", wiz_config)):
    if isinstance(wobj, list):
        port_items = [
            it for step in wobj if isinstance(step, dict)
            for it in (step.get("items") or [])
            if isinstance(it, dict) and it.get("field") == "wizard_port"
        ]
        if not port_items:
            errors.append(f"{wname} 缺少 wizard_port 自定义端口字段")
        elif str(port_items[0].get("initValue") or "") != str(kv.get("service_port") or ""):
            errors.append(f"{wname} wizard_port initValue 与 manifest.service_port 不一致")

if isinstance(wiz_install, list):
    pw_items = [
        it for step in wiz_install if isinstance(step, dict)
        for it in (step.get("items") or [])
        if isinstance(it, dict) and it.get("field") == "wizard_password" and it.get("type") == "password"
    ]
    if not pw_items:
        errors.append("wizard/install 缺少初始访问口令字段 wizard_password (type=password)")

if isinstance(wiz_config, list):
    cfg_dup_pw = [
        it for step in wiz_config if isinstance(step, dict)
        for it in (step.get("items") or [])
        if isinstance(it, dict) and it.get("field") == "wizard_password"
    ]
    if cfg_dup_pw:
        errors.append("wizard/config 不得与 wizard/install 共用同名 wizard_password 字段（防止飞牛平台回填安装口令），应使用 wizard_reset_password")

if isinstance(wiz_upgrade, list):
    upg_port_items = [
        it for step in wiz_upgrade if isinstance(step, dict)
        for it in (step.get("items") or [])
        if isinstance(it, dict) and it.get("field") == "wizard_port"
    ]
    if upg_port_items:
        errors.append("wizard/upgrade 不应包含 wizard_port 字段（避免升级时覆盖用户自定义端口）")

if isinstance(wiz_uninstall, list):
    uninst_items = [
        it for step in wiz_uninstall if isinstance(step, dict)
        for it in (step.get("items") or [])
        if isinstance(it, dict) and it.get("field") == "wizard_data_action"
    ]
    if not uninst_items:
        errors.append("wizard/uninstall 缺少 wizard_data_action 数据清理选项字段")
    else:
        opt_vals = {str(o.get("value")) for o in (uninst_items[0].get("options") or []) if isinstance(o, dict)}
        if not {"keep", "delete"}.issubset(opt_vals):
            errors.append(f"wizard/uninstall wizard_data_action 必须包含 keep 与 delete 选项，实际: {opt_vals}")

# 4. 图标尺寸与一致性校验
ic64_out = check_png("ICON.PNG", (64, 64))
ic256_out = check_png("ICON_256.PNG", (256, 256))
ic64_in = check_png("app/ui/images/icon_64.png", (64, 64))
ic256_in = check_png("app/ui/images/icon_256.png", (256, 256))
if ic64_out and ic64_in and ic64_out != ic64_in:
    errors.append("ICON.PNG 与 app/ui/images/icon_64.png 字节不一致")
if ic256_out and ic256_in and ic256_out != ic256_in:
    errors.append("ICON_256.PNG 与 app/ui/images/icon_256.png 字节不一致")

# 5. cmd/main 必须支持停止态返回 exit 3
cmd_main = open(os.path.join(app_dir, "cmd/main"), encoding="utf-8").read()
if "exit 3" not in cmd_main:
    errors.append("cmd/main 未包含 status 停机返回 exit 3")

# 6. 校验必需运行文件存在
for req_app in ("app/server.py", "app/wps_api.py", "app/wps_crypto.py",
                "app/wps_auth.py", "app/notifier.py", "app/CHANGELOG.md",
                "app/ui/index.html"):
    if not os.path.isfile(os.path.join(app_dir, req_app)):
        errors.append(f"缺少应用文件: {req_app}")

if errors:
    print("发布前门禁校验失败：")
    for e in errors:
        print(f"  - {e}")
    sys.exit(1)
print(f"    门禁预检通过 (appname={kv['appname']}, version={kv['version']}, port={kv['service_port']})")
PY

echo "==> [2/5] 准备规范化 staging 目录"
cp -R "${APP_DIR}/cmd"        "${STAGE}/cmd"
cp -R "${APP_DIR}/config"     "${STAGE}/config"
cp -R "${APP_DIR}/wizard"     "${STAGE}/wizard"
cp "${APP_DIR}/ICON.PNG"      "${STAGE}/ICON.PNG"
cp "${APP_DIR}/ICON_256.PNG"  "${STAGE}/ICON_256.PNG"

chmod 755 "${STAGE}"/cmd/*
chmod 644 "${STAGE}"/wizard/*
chmod 644 "${STAGE}"/config/privilege "${STAGE}"/config/resource
chmod 644 "${STAGE}"/ICON.PNG "${STAGE}"/ICON_256.PNG

echo "==> [3/5] 使用 Python tarfile 生成规范化 app.tgz 与外层 ${APPNAME}.fpk"
python3 - "${APP_DIR}" "${STAGE}" "${OUT}" <<'PY'
import hashlib, io, os, re, sys, tarfile

app_dir, stage_dir, out_fpk = sys.argv[1], sys.argv[2], sys.argv[3]

EXCLUDE_NAMES = {"__pycache__", ".DS_Store", ".git", ".gitignore"}

def is_excluded(name: str) -> bool:
    if name in EXCLUDE_NAMES or name.startswith("._"):
        return True
    if name.endswith((".pyc", ".pyo")):
        return True
    return False

def add_normalized(tf: tarfile.TarFile, src_path: str, arcname: str, exec_dir_prefix: str = None):
    st = os.lstat(src_path)
    is_dir = os.path.isdir(src_path)
    ti = tarfile.TarInfo(name=arcname)
    ti.uid = 0
    ti.gid = 0
    ti.uname = "root"
    ti.gname = "root"
    ti.mtime = int(st.st_mtime)
    ti.pax_headers = {}
    if is_dir:
        ti.type = tarfile.DIRTYPE
        ti.mode = 0o755
        ti.size = 0
        tf.addfile(ti)
        for child in sorted(os.listdir(src_path)):
            if is_excluded(child):
                continue
            add_normalized(
                tf,
                os.path.join(src_path, child),
                f"{arcname}/{child}",
                exec_dir_prefix=exec_dir_prefix,
            )
    else:
        ti.type = tarfile.REGTYPE
        if exec_dir_prefix and arcname.startswith(exec_dir_prefix + "/"):
            ti.mode = 0o755
        else:
            ti.mode = 0o644
        data = open(src_path, "rb").read()
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))

# 1. 构建内层 app.tgz（与官方 fnpack 行为一致：打包 app/ 内容并附带外层 config/）
app_tgz_path = os.path.join(stage_dir, "app.tgz")
app_root = os.path.join(app_dir, "app")
app_entries = [
    "server.py", "wps_api.py", "wps_crypto.py", "wps_auth.py",
    "notifier.py", "CHANGELOG.md", "ui",
]
with tarfile.open(app_tgz_path, "w:gz", format=tarfile.GNU_FORMAT) as tf:
    for entry in app_entries:
        add_normalized(tf, os.path.join(app_root, entry), entry)
    add_normalized(tf, os.path.join(app_dir, "config"), "config")

# 2. 计算 app.tgz MD5 并写入 staged manifest
app_tgz_md5 = hashlib.md5(open(app_tgz_path, "rb").read()).hexdigest()
print(f"    app.tgz md5 (checksum) = {app_tgz_md5}")

manifest_src = open(os.path.join(app_dir, "manifest"), encoding="utf-8").read()
manifest_out = re.sub(
    r"^checksum\s*=.*$",
    f"checksum              = {app_tgz_md5}",
    manifest_src,
    flags=re.M,
)
with open(os.path.join(stage_dir, "manifest"), "w", encoding="utf-8") as f:
    f.write(manifest_out)

# 3. 构建外层 .fpk
if os.path.exists(out_fpk):
    os.remove(out_fpk)

outer_entries = [
    "app.tgz", "cmd", "config", "ICON.PNG", "ICON_256.PNG", "manifest", "wizard"
]
with tarfile.open(out_fpk, "w:gz", format=tarfile.GNU_FORMAT) as tf:
    for entry in outer_entries:
        add_normalized(tf, os.path.join(stage_dir, entry), entry, exec_dir_prefix="cmd")

print(f"    已生成: {out_fpk} ({os.path.getsize(out_fpk)} bytes)")
PY

echo "==> [4/5] 成品包回读校验"
python3 - "${OUT}" <<'PY'
import hashlib, io, json, sys, tarfile

fpk = sys.argv[1]
errors = []

with tarfile.open(fpk, "r:gz") as tf:
    names = []
    manifest_txt = ""
    app_tgz_bytes = None
    for m in tf.getmembers():
        names.append(m.name)
        if m.uid != 0 or m.gid != 0 or m.uname != "root" or m.gname != "root":
            errors.append(f"外层属主未归零: {m.name} ({m.uid}:{m.gid} {m.uname}:{m.gname})")
        if "._" in m.name or ".DS_Store" in m.name or "__pycache__" in m.name:
            errors.append(f"外层含垃圾文件: {m.name}")
        if m.name.startswith("wizard/") and m.isfile() and (m.mode & 0o777) != 0o644:
            errors.append(f"{m.name} 权限应为 0644，实际 {oct(m.mode & 0o777)}")
        if m.name == "config/resource" and (m.mode & 0o777) != 0o644:
            errors.append(f"外层 config/resource 权限应为 0644，实际 {oct(m.mode & 0o777)}")
        if m.name.startswith("cmd/") and m.isfile() and (m.mode & 0o777) != 0o755:
            errors.append(f"{m.name} 权限应为 0755，实际 {oct(m.mode & 0o777)}")
        if m.name == "manifest":
            manifest_txt = tf.extractfile(m).read().decode("utf-8")
        if m.name == "app.tgz":
            app_tgz_bytes = tf.extractfile(m).read()

    for req in ("app.tgz", "cmd", "config", "ICON.PNG", "ICON_256.PNG", "manifest", "wizard"):
        if req not in names:
            errors.append(f"外层缺少必需条目: {req}")

    if app_tgz_bytes is None:
        errors.append("未找到 app.tgz")
    else:
        actual_md5 = hashlib.md5(app_tgz_bytes).hexdigest()
        m_sum = ""
        for line in manifest_txt.splitlines():
            if line.startswith("checksum"):
                m_sum = line.split("=", 1)[1].strip()
        if m_sum != actual_md5:
            errors.append(f"checksum 不匹配: manifest={m_sum} vs actual={actual_md5}")

        with tarfile.open(fileobj=io.BytesIO(app_tgz_bytes), mode="r:gz") as itf:
            seen_inner = set()
            for im in itf.getmembers():
                if im.name in seen_inner:
                    errors.append(f"内层存在重复归档条目: {im.name}")
                seen_inner.add(im.name)
                if im.uid != 0 or im.gid != 0 or im.uname != "root" or im.gname != "root":
                    errors.append(f"内层属主未归零: {im.name}")
                if "._" in im.name or ".DS_Store" in im.name or "__pycache__" in im.name:
                    errors.append(f"内层含垃圾文件: {im.name}")
                if im.name == "config/resource":
                    if (im.mode & 0o777) != 0o644:
                        errors.append(f"内层 config/resource 权限应为 0644，实际 {oct(im.mode & 0o777)}")
                    if json.loads(itf.extractfile(im).read().decode("utf-8")) != {}:
                        errors.append("内层 config/resource 内容不为 {}")

if errors:
    print("成品包回读校验失败：")
    for e in errors:
        print(f"  - {e}")
    sys.exit(1)

print("    成品包回读校验全部通过！")
PY

echo "==> [5/5] 打包完成与官方商店签名指引"
ls -lh "${OUT}"
echo ""
echo "提示：当前产物为本地测试/侧载规范包（未附带商店开发者签名）。"
echo "提交飞牛 fnOS 官方应用商店审核前，请使用官方 fnpack 工具配合开发者证书执行正式构建与签名："
echo "  fnpack build --sign <cert.pem> --key <private.key>   (具体参数请以最新版 fnpack --help 及飞牛开发者中心文档为准)"
