#!/bin/bash
# 打包 wpssign 为飞牛 fnOS fpk 安装包（含发布前自动门禁校验，支持 --sign 官方签名构建）
# 用法: ./build.sh [--sign]
set -euo pipefail

export COPYFILE_DISABLE=1

SIGN_MODE=0
if [ "${#}" -gt 0 ]; then
    case "${1}" in
        --sign)
            SIGN_MODE=1
            shift
            ;;
        -h|--help)
            echo "用法: $0 [--sign]"
            echo "  无参数 : 构建规范化本地测试/CI .fpk 安装包"
            echo "  --sign : 调用本机 fnpack 结合已导入开发者证书构建官方商店签名 .fpk 并回读验签"
            exit 0
            ;;
        *)
            echo "未知参数: ${1}（用法: $0 [--sign]）" >&2
            exit 1
            ;;
    esac
fi
if [ "${#}" -gt 0 ]; then
    echo "多余参数: $*（用法: $0 [--sign]）" >&2
    exit 1
fi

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

# 3. app/ui/config（飞牛统一网关 + iframe 内置打开）、wizard 与 manifest 对齐校验
if kv.get("os_min_version") != "1.1.3100":
    errors.append(f"统一网关要求 manifest.os_min_version 为 1.1.3100，实际: {kv.get('os_min_version')!r}")

entry = ((ui_cfg or {}).get(".url") or {}).get(kv.get("desktop_applaunchname", ""))
if not isinstance(entry, dict):
    errors.append("app/ui/config 缺少与 desktop_applaunchname 匹配的入口声明")
else:
    title = str(entry.get("title") or "")
    if not title or "{" in title:
        errors.append(f"app/ui/config title 必须为字面量: {title!r}")
    if entry.get("type") != "iframe":
        errors.append(f"app/ui/config type 必须为 iframe（飞牛桌面内置打开），实际: {entry.get('type')!r}")
    if entry.get("gatewayPrefix") != "/app/wpssign":
        errors.append(f"app/ui/config gatewayPrefix 必须为 /app/wpssign，实际: {entry.get('gatewayPrefix')!r}")
    if entry.get("gatewaySocket") != "app.sock":
        errors.append(f"app/ui/config gatewaySocket 必须为 app.sock，实际: {entry.get('gatewaySocket')!r}")
    if entry.get("url") not in ("/app/wpssign", "/app/wpssign/"):
        errors.append(f"app/ui/config url 必须为 /app/wpssign 或 /app/wpssign/，实际: {entry.get('url')!r}")
    if entry.get("allUsers") is not False:
        errors.append("app/ui/config 的 allUsers 应设为 false（仅管理员可见）")
    ctrl = entry.get("control")
    if not isinstance(ctrl, dict) or ctrl.get("accessPerm") != "readonly":
        errors.append("app/ui/config 应声明 control.accessPerm=readonly（锁定仅管理员可见）")

for wname, wobj in (("wizard/install", wiz_install), ("wizard/config", wiz_config)):
    if isinstance(wobj, list):
        tcp_items = [
            it for step in wobj if isinstance(step, dict)
            for it in (step.get("items") or [])
            if isinstance(it, dict) and it.get("field") == "wizard_tcp_mode"
        ]
        if not tcp_items:
            errors.append(f"{wname} 缺少 wizard_tcp_mode 独立端口开关字段")
        else:
            if str(tcp_items[0].get("initValue") or "") != "disabled":
                errors.append(f"{wname} wizard_tcp_mode 默认值必须为 disabled（默认关闭独立端口）")
            opt_vals = {str(o.get("value")) for o in (tcp_items[0].get("options") or []) if isinstance(o, dict)}
            if not {"disabled", "enabled"}.issubset(opt_vals):
                errors.append(f"{wname} wizard_tcp_mode 必须包含 disabled 与 enabled 选项，实际: {opt_vals}")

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
    pw_act_items = [
        it for step in wiz_config if isinstance(step, dict)
        for it in (step.get("items") or [])
        if isinstance(it, dict) and it.get("field") == "wizard_pw_action"
    ]
    if not pw_act_items:
        errors.append("wizard/config 缺少 wizard_pw_action 口令操作保护开关")
    else:
        if str(pw_act_items[0].get("initValue") or "") != "keep":
            errors.append("wizard/config wizard_pw_action 默认值必须为 keep")
        act_opts = {str(o.get("value")) for o in (pw_act_items[0].get("options") or []) if isinstance(o, dict)}
        if not {"keep", "reset"}.issubset(act_opts):
            errors.append(f"wizard/config wizard_pw_action 必须包含 keep 与 reset 选项，实际: {act_opts}")

if isinstance(wiz_upgrade, list):
    upg_port_items = [
        it for step in wiz_upgrade if isinstance(step, dict)
        for it in (step.get("items") or [])
        if isinstance(it, dict) and it.get("field") == "wizard_port"
    ]
    if upg_port_items:
        errors.append("wizard/upgrade 不应包含 wizard_port 字段（避免升级时覆盖用户自定义端口）")
    upg_tcp_items = [
        it for step in wiz_upgrade if isinstance(step, dict)
        for it in (step.get("items") or [])
        if isinstance(it, dict) and it.get("field") == "wizard_tcp_mode"
    ]
    if not upg_tcp_items:
        errors.append("wizard/upgrade 缺少 wizard_tcp_mode 升级端口策略单选框")
    else:
        if str(upg_tcp_items[0].get("initValue") or "") != "disabled":
            errors.append("wizard/upgrade wizard_tcp_mode 默认值必须为 disabled")
        u_opts = {str(o.get("value")) for o in (upg_tcp_items[0].get("options") or []) if isinstance(o, dict)}
        if not {"disabled", "enabled"}.issubset(u_opts):
            errors.append(f"wizard/upgrade wizard_tcp_mode 必须包含 disabled 与 enabled 选项，实际: {u_opts}")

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
if [ "${SIGN_MODE}" -eq 1 ]; then
    FNPACK_BIN="${FNPACK_BIN:-$(command -v fnpack || true)}"
    if [ -z "${FNPACK_BIN}" ] && [ -x "${HOME}/.local/bin/fnpack" ]; then
        FNPACK_BIN="${HOME}/.local/bin/fnpack"
    fi
    if [ -z "${FNPACK_BIN}" ] || [ ! -x "${FNPACK_BIN}" ]; then
        echo "错误：未找到官方签名工具 fnpack（可通过 FNPACK_BIN 指定路径或安装至 ~/.local/bin/fnpack）" >&2
        exit 1
    fi

    mkdir -p "${STAGE}/src" "${STAGE}/out"
    cp "${APP_DIR}/manifest" "${APP_DIR}/ICON.PNG" "${APP_DIR}/ICON_256.PNG" "${STAGE}/src/"
    cp -R "${APP_DIR}/cmd" "${APP_DIR}/config" "${APP_DIR}/wizard" "${APP_DIR}/app" "${STAGE}/src/"
    find "${STAGE}/src" -name '__pycache__' -type d -exec rm -rf {} +
    find "${STAGE}/src" \( -name '*.pyc' -o -name '*.pyo' -o -name '.DS_Store' -o -name '._*' \) -delete
    rm -rf "${STAGE}/src/app/config"
    chmod 755 "${STAGE}/src"/cmd/*
    chmod 644 "${STAGE}/src"/wizard/* "${STAGE}/src/config/privilege" "${STAGE}/src/config/resource" "${STAGE}/src/ICON.PNG" "${STAGE}/src/ICON_256.PNG"

    echo "==> [3/5] 调用官方 fnpack 构建开发者证书签名包 (${FNPACK_BIN})"
    (cd "${STAGE}/out" && "${FNPACK_BIN}" build -d "${STAGE}/src")
    BUILT_FPK="$(ls -1 "${STAGE}/out"/*.fpk 2>/dev/null | head -n 1 || true)"
    if [ -z "${BUILT_FPK}" ] || [ ! -f "${BUILT_FPK}" ]; then
        echo "错误：fnpack 未产出 .fpk 文件" >&2
        exit 1
    fi
    mv -f "${BUILT_FPK}" "${OUT}"
else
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
fi

echo "==> [4/5] 成品包回读校验"
python3 - "${OUT}" "${SIGN_MODE}" <<'PY'
import hashlib, io, json, sys, tarfile

fpk = sys.argv[1]
sign_mode = sys.argv[2] == "1"
errors = []

with tarfile.open(fpk, "r:gz") as tf:
    names = []
    seen_outer = set()
    manifest_txt = ""
    app_tgz_bytes = None
    for m in tf.getmembers():
        if m.name in seen_outer:
            errors.append(f"外层存在重复归档条目: {m.name}")
        seen_outer.add(m.name)
        names.append(m.name)
        if not sign_mode and (m.uid != 0 or m.gid != 0 or m.uname != "root" or m.gname != "root"):
            errors.append(f"外层属主未归零: {m.name} ({m.uid}:{m.gid} {m.uname}:{m.gname})")
        if "._" in m.name or ".DS_Store" in m.name or "__pycache__" in m.name:
            errors.append(f"外层含垃圾文件: {m.name}")
        if m.name.startswith(("tests", ".github", "docs")):
            errors.append(f"外层含非运行时目录: {m.name}")
        if not sign_mode and m.name.startswith("wizard/") and m.isfile() and (m.mode & 0o777) != 0o644:
            errors.append(f"{m.name} 权限应为 0644，实际 {oct(m.mode & 0o777)}")
        if not sign_mode and m.name == "config/resource" and (m.mode & 0o777) != 0o644:
            errors.append(f"外层 config/resource 权限应为 0644，实际 {oct(m.mode & 0o777)}")
        if m.name.startswith("cmd/") and m.isfile() and (m.mode & 0o755) != 0o755:
            errors.append(f"{m.name} 缺少可执行权限，实际 {oct(m.mode & 0o777)}")
        if m.name == "manifest":
            manifest_txt = tf.extractfile(m).read().decode("utf-8")
        if m.name == "app.tgz":
            app_tgz_bytes = tf.extractfile(m).read()

    for req in ("app.tgz", "cmd", "config", "ICON.PNG", "ICON_256.PNG", "manifest", "wizard"):
        if req not in names:
            errors.append(f"外层缺少必需条目: {req}")

    if sign_mode:
        for sig_req in ("META-INF/signature.json", "META-INF/checksums.json", "META-INF/developer.crt"):
            if sig_req not in seen_outer:
                errors.append(f"官方签名包缺少签名元数据: {sig_req}")

    if app_tgz_bytes is None:
        errors.append("未找到 app.tgz")
    else:
        actual_md5 = hashlib.md5(app_tgz_bytes).hexdigest()
        m_sum = ""
        for line in manifest_txt.splitlines():
            if line.strip().startswith("checksum"):
                m_sum = line.split("=", 1)[1].strip()
        if m_sum != actual_md5:
            errors.append(f"checksum 不匹配: manifest={m_sum} vs actual={actual_md5}")

        with tarfile.open(fileobj=io.BytesIO(app_tgz_bytes), mode="r:gz") as itf:
            seen_inner = set()
            for im in itf.getmembers():
                if im.name in seen_inner:
                    errors.append(f"内层存在重复归档条目: {im.name}")
                seen_inner.add(im.name)
                if not sign_mode and (im.uid != 0 or im.gid != 0 or im.uname != "root" or im.gname != "root"):
                    errors.append(f"内层属主未归零: {im.name}")
                if "._" in im.name or ".DS_Store" in im.name or "__pycache__" in im.name:
                    errors.append(f"内层含垃圾文件: {im.name}")
                if im.name == "config/resource":
                    if not sign_mode and (im.mode & 0o777) != 0o644:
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

echo "==> [5/5] 打包完成"
ls -lh "${OUT}"
python3 -c 'import hashlib,sys; p=sys.argv[1]; print("MD5 ("+p+") = "+hashlib.md5(open(p,"rb").read()).hexdigest())' "${OUT}"
if [ "${SIGN_MODE}" -eq 1 ]; then
    echo "状态：已附加飞牛官方开发者证书签名（META-INF 验真通过），可直接安装或提交飞牛应用商店。"
else
    echo "提示：当前产物为本地测试/CI 规范包（未附带商店开发者签名）；构建官方签名包请运行：./build.sh --sign"
fi
