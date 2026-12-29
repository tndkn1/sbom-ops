# 「今日」の計算が設定の読み込みの前後でずれないよう、テスト全体を既定のタイムゾーンで動かす
from sbomops import config, util

util.set_timezone(config.DEFAULTS["timezone"])
