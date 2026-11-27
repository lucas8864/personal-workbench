#!/bin/bash
# 个人工作台一键安装（在线构建或离线镜像二选一）
set -e
cd "$(dirname "$0")"

echo "== 个人工作台安装 =="

if ! command -v docker >/dev/null 2>&1; then
  echo "未检测到 Docker，请先安装 Docker 后再运行本脚本。"
  exit 1
fi

# 离线模式：同目录有镜像 tar 时优先加载（无需外网拉取基础镜像）
if [ -f workbench-image.tar ]; then
  echo "检测到离线镜像，正在加载..."
  docker load -i workbench-image.tar
fi

# 首次安装设置管理员初始密码（用户名固定 admin）
if [ ! -f .env ]; then
  read -r -p "请设置管理员初始密码（至少8位）: " PW
  echo "ADMIN_PASSWORD=$PW" > .env
  echo "已写入 .env"
fi

mkdir -p data
docker compose up -d --build

echo "等待服务就绪..."
for i in $(seq 1 30); do
  if curl -fs http://localhost:3000/healthz >/dev/null 2>&1; then
    echo ""
    echo "安装完成！"
    echo "访问地址: http://服务器IP:3000"
    echo "管理员账号: admin（密码为安装时设置的初始密码，登录后请在设置里修改）"
    curl -s http://localhost:3000/healthz
    echo ""
    exit 0
  fi
  sleep 1
done

echo "服务未在30秒内就绪，请查看日志: docker compose logs -f"
exit 1
