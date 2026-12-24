<script setup lang="ts">
import { computed, ref } from 'vue'
import type { Config } from '@/api'
import { dirty, draft, tabs, type Tab } from '@/settings'
import Icon from '@/components/icons/Icon.vue'
import OptionRow from '@/components/OptionRow.vue'

const props = defineProps<{ config: Config }>()
const tab = defineModel<Tab>('tab', { required: true })
const commonCountries = ['US', 'KR', 'JP', 'SG', 'HK', 'TW', 'CN']
const expanded = ref(false)
const countries = computed(() => {
  const codes = Object.keys(props.config.available_countries)
  return [...commonCountries, ...codes.filter(code => !commonCountries.includes(code)
    && (expanded.value || draft.included_countries.includes(code)))]
})
function selectCommon() {
  draft.included_countries = [...new Set([...draft.included_countries, ...commonCountries])]
}
const protocols = computed(() => [...new Set([...(props.config.available_protocols ?? []), ...draft.excluded_protocols])])

const modes = [
  {
    value: 'shadow' as const,
    title: '旁路对照（shadow）',
    desc: '正常采集 IPPure 纯净度与出口属性并写入决策记录，属性筛选仅用于差异预览，不改变当前正式发布。'
  },
  {
    value: 'dual_track' as const,
    title: '双轨正式生效（dual_track）',
    desc: '轨道 A（纯净度）与轨道 B（出口属性）并行生效，下方属性筛选及规则页属性优选组正式参与发布。'
  },
  {
    value: 'exit_only' as const,
    title: '最小采集 · 仅出口（exit_only）',
    desc: '完全关闭 IPPure 请求，仅执行连通性与多站两轮出口验证，节点页属性栏明确显示「未启用」。'
  }
]
</script>
<template>
  <div class="tab-strip" role="group" aria-label="检测策略分组">
    <button v-for="(title, key) in tabs" :key="key" :aria-pressed="tab === key" type="button" @click="tab = key">
      {{ title }}<i v-if="dirty(key)" class="dirty-dot" aria-label="有未保存修改"></i>
    </button>
  </div>

  <!-- 1. 连通与出口验证 -->
  <div v-show="tab === 'connectivity'" class="space-y-5">
    <section class="panel block-panel">
      <h2><Icon name="pulse" />连通与出口验证</h2>
      <label class="field wide">出口验证
        <select v-model="draft.exit_verification" name="exit_verification">
          <option value="strict">严格验证 · 至少两个站点连续两轮成功</option>
          <option value="relaxed">宽松验证 · 一个可信渠道返回公网 IP 即可</option>
          <option value="optional">不强制验证 · 允许已测通的节点缺少出口 IP</option>
        </select>
        <small v-if="draft.exit_verification === 'strict'">至少两个相同站点须连续两轮返回有效公网 IP，IPv4 与 IPv6 分开计数。</small>
        <small v-else>普通节点先查 IPQuery。<template v-if="config.ipinfo_configured">缺少出口 IP 或地区时，通过待测节点向 IPinfo Lite 补查。</template>仅返回服务器本机地址的普通节点复核后仍会淘汰。</small>
        <small v-if="draft.exit_verification === 'optional'" :class="{ 'error-text': !draft.connectivity_enabled }">
          必须开启独立连通性检测。未查到出口的实测可用节点标为未验证，继续后续筛选。豁免测速的节点仍需获取出口 IP。
        </small>
      </label>
      <label class="field wide mt-4">动态出口策略
        <select v-model="draft.exit_policy" name="exit_policy">
          <option value="fixed">严格固定 IP</option>
          <option value="subnet">允许同网段动态出口（IPv4 /24、IPv6 /64，默认）</option>
          <option value="any">不限制动态出口</option>
        </select>
        <small>只控制是否允许出口 IP 变化。选择「不限制动态出口」仍按上方出口验证方式判断。</small>
        <small v-if="draft.exit_policy !== 'any'">同一地址族内同时检查本轮和历史出口。{{ draft.exit_policy === 'fixed' ? '所有 IP 必须一致。' : 'IPv4 须在同一 /24 内，IPv6 须在同一 /64 内。' }}</small>
      </label>
      <OptionRow v-model="draft.exit_dedup_enabled" name="exit_dedup_enabled" label="同出口同协议去重">
        同一出口 IP 和协议只保留一个节点。无出口 IP 的节点不参与，关闭后仍会移除完全重复的配置。
      </OptionRow>
      <div v-if="config.exit_sites" class="info my-4">
        <strong>出口 IP 查询站点</strong>
        <p class="mt-2">备用数据源 <a href="https://ipinfo.io/" target="_blank" rel="noopener noreferrer"
          class="underline underline-offset-2">IPinfo Lite</a> · {{ config.ipinfo_configured ? '已配置' : '未配置' }}</p>
        <div class="grid gap-3 mt-2 sm:grid-cols-2 xl:grid-cols-4">
          <div v-for="(sites, label) in config.exit_sites" :key="label" class="min-w-0">
            <div class="font-medium mb-1">{{ label }}</div>
            <a v-for="site in sites" :key="site" :href="site" target="_blank" rel="noopener noreferrer"
               class="block break-all underline underline-offset-2 py-0.5">{{ site.replace('https://', '') }}</a>
          </div>
        </div>
        <p class="mt-2">点击链接将使用当前浏览器的网络访问站点。节点检测由服务器通过所选代理执行。</p>
      </div>
      <OptionRow v-model="draft.connectivity_enabled" name="connectivity_enabled" label="独立检测连通性">
        开启后先访问指定测试地址，再按出口验证设置筛选。关闭时须选择严格或宽松验证。
      </OptionRow>
      <div v-if="!draft.connectivity_enabled" class="info mt-4">
        <strong>仅验证出口可用性</strong>
        <p class="mt-1">不测指定地址的成功率和延迟。开启去重时优先保留有效响应更多、复核更快的节点。</p>
      </div>
      <OptionRow v-if="draft.connectivity_enabled" v-model="draft.purity_delay_screen" name="purity_delay_screen" label="批量检测连通性">
        开启后分批采样，失败节点会在淘汰前降低并发逐个复测一轮。每轮独立判断，同一目标须通过多数采样。
      </OptionRow>
      <div v-if="draft.connectivity_enabled" class="fields">
        <label class="field wide">测试地址
          <input v-model="draft.connectivity_url" name="connectivity_url" type="url" required pattern="https?://.+" maxlength="2048" spellcheck="false" />
          <small v-if="draft.connectivity_url !== 'https://www.gstatic.com/generate_204'">主测未达标时，用 www.gstatic.com/generate_204 按相同轮数独立复测。任一目标达标即可通过。</small>
        </label>
        <label class="field">单次超时（毫秒）
          <input v-model="draft.connectivity_timeout_ms" name="connectivity_timeout_ms" type="number" min="1000" max="30000" required />
        </label>
        <label class="field">连续检测次数
          <select v-model="draft.connectivity_rounds" name="connectivity_rounds">
            <option :value="3">3 次，至少通过 2 次</option>
            <option :value="5">5 次，至少通过 3 次</option>
          </select>
        </label>
        <label v-if="draft.purity_delay_screen" class="field wide">每批节点数（每个检测进程）
          <input v-model="draft.connectivity_batch_size" name="connectivity_batch_size" type="number" min="1" max="500" step="1" required />
          <small>范围 1–500，建议从 50 开始。批量越大，越容易因资源竞争而超时。</small>
          <small v-if="draft.purity_workers > 0 && draft.connectivity_batch_size > 0 && draft.connectivity_batch_size <= 500">
            按「IPPure 纯净度」中的 {{ draft.purity_workers }} 个并行进程计算，每次合计最多检测 {{ draft.purity_workers * draft.connectivity_batch_size }} 个节点。
          </small>
          <small v-if="draft.purity_workers * draft.connectivity_batch_size > 400" class="error-text">
            同时检测超过 400 个节点，低配服务器可能出现整批超时。建议减小批量或并行数。
          </small>
        </label>
      </div>
    </section>
    <section class="panel block-panel">
      <h2><Icon name="sliders" />节点筛选与豁免</h2>
      <div class="fields">
        <fieldset class="field wide">
          <legend>仅保留选定国家或地区</legend>
          <p class="hint mt-1">不勾选时不限地区。先按名称排除明确不匹配的普通节点，名称未识别的节点和自定义前置留待复核。优先按本轮出口 IP 归属判断并更新旗帜，仍无法识别或不在所选地区的节点不发布。</p>
          <p class="hint mt-1">名称无法识别地区时，即使关闭全部评分，也会通过节点查询出口 IP 和地区。连通性豁免节点也会查询，后置节点通过前置链路查询。</p>
          <div class="flex flex-wrap gap-2 mt-3">
            <label v-for="code in countries" :key="code" class="protocol">
              <input v-model="draft.included_countries" type="checkbox" name="included_countries" :value="code" />
              {{ config.available_countries[code] }} <span class="hint">{{ code }}</span>
            </label>
          </div>
          <div class="flex flex-wrap items-center gap-x-4 gap-y-2 mt-2">
            <span class="hint">{{ draft.included_countries.length ? `已选 ${draft.included_countries.length} 项` : '不限国家或地区' }}</span>
            <button type="button" class="text-link" :aria-expanded="expanded" @click="expanded = !expanded">{{ expanded ? '收起' : '更多国家或地区' }}</button>
            <button type="button" class="text-link" @click="selectCommon">选中常用地区</button>
            <button v-if="draft.included_countries.length" type="button" class="text-link" @click="draft.included_countries = []">清空选择</button>
          </div>
        </fieldset>
        <fieldset class="field wide"><legend>排除协议</legend>
          <p class="hint mt-1">选中的协议不会参与检测，也不会出现在合并订阅中。</p>
          <div class="flex flex-wrap gap-2 mt-3">
            <label v-for="protocol in protocols" :key="protocol" class="protocol">
              <input v-model="draft.excluded_protocols" type="checkbox" name="excluded_protocols" :value="protocol" />{{ protocol }}
            </label>
          </div>
        </fieldset>
        <label class="field wide">{{ draft.connectivity_enabled ? '跳过连通性测试的节点关键字' : '豁免纯净度过滤的普通节点关键字' }}
          <input v-model="draft.connectivity_skip_keywords" name="connectivity_skip_keywords" placeholder="多个关键字用逗号分隔" />
          <small>不区分大小写。匹配的普通节点可跳过独立测速和纯净度过滤，仍须验证出口。HTTP 和静态 TCP 节点仍须验证完整链路。</small>
        </label>
      </div>
    </section>
  </div>

  <!-- 2. IPPure 纯净度（轨道 A） -->
  <section v-show="tab === 'purity'" class="panel block-panel">
    <h2><Icon name="shield" />IPPure 纯净度（轨道 A）</h2>
    <OptionRow v-model="draft.purity_enabled" name="purity_enabled" label="启用纯净度检测">
      同一出口 IP 优先复用 24 小时内的 IPPure 风险分（0–100，越低越纯净）。「🎯 纯净优选」仅采用 IPPure 分数，默认阈值 15。Q 表示 IPQuery 备用分，?% 表示暂无评分。
    </OptionRow>
    <OptionRow v-model="draft.purity_filter_enabled" name="purity_filter_enabled" label="纯净度过滤">
      对通过出口验证的节点按本轮或历史评分筛选。无评分的节点会被排除，豁免节点除外。
    </OptionRow>
    <div class="fields">
      <label v-if="draft.purity_filter_enabled" class="field">纯净度预留上限（%）
        <input v-model="draft.purity_threshold" name="purity_threshold" type="number" min="0" max="100" step="any" required />
        <small>保留评分小于或等于该值的节点。没有符合条件的节点时输出为空。</small>
      </label>
      <label class="field">检测并行数
        <input v-model="draft.purity_workers" name="purity_workers" type="number" min="1" max="8" required />
        <small>范围 1–8，每个并行任务使用一个独立内核。2 GB 服务器建议不超过 4。</small>
      </label>
    </div>
  </section>

  <!-- 3. 出口属性与运行模式（轨道 B） -->
  <div v-show="tab === 'attributes'" class="space-y-5">
    <section class="panel block-panel">
      <h2><Icon name="nodes" />运行模式与缓存周期</h2>
      <fieldset class="mt-4 space-y-2.5" aria-label="双轨运行模式">
        <legend class="text-sm font-medium text-[var(--ink-soft)] mb-2">选择运行模式</legend>
        <label
          v-for="item in modes"
          :key="item.value"
          class="mode-card"
          :class="{ selected: draft.purity_attr_mode === item.value }"
        >
          <input v-model="draft.purity_attr_mode" type="radio" name="purity_attr_mode" :value="item.value" />
          <div class="min-w-0">
            <strong class="block text-sm">{{ item.title }}</strong>
            <small class="mt-0.5">{{ item.desc }}</small>
          </div>
        </label>
      </fieldset>
      <div class="fields mt-5">
        <label class="field">出口属性缓存有效期（小时）
          <input v-model.number="draft.attribute_ttl_hours" name="attribute_ttl_hours" type="number" min="1" max="720" step="1" required />
          <small>范围 1–720 小时（默认 24 小时）。按精确出口 IP 与地址族独立缓存，同网段不同 IP 绝不互借。</small>
        </label>
      </div>
    </section>

    <section class="panel block-panel">
      <h2><Icon name="filter" />出口属性筛选（IPPure 轨道 B）</h2>
      <p class="hint mt-2">
        基于 IPPure 单次响应白名单解析的住宅与广播属性，与纯净度（轨道 A）独立筛选；字段缺失保持「未知」，绝不自动推断为「非住宅」或「非广播」。
      </p>
      <div v-if="draft.purity_attr_mode !== 'dual_track'" class="info mt-4">
        当前处于「{{ draft.purity_attr_mode === 'shadow' ? '旁路对照' : '仅出口' }}」模式：下方开关已可保存并前往「规则与转换」执行策略差异预览，切换为「双轨正式生效」后参与正式发布。
      </div>
      <div v-if="draft.purity_attr_mode === 'dual_track' && draft.attribute_filter_enabled && !draft.purity_enabled" class="alert mt-4" role="alert">
        当前在「IPPure 纯净度」中关闭了纯净度检测；双轨正式生效模式下启用出口属性筛选时，必须同时开启 IPPure 纯净度检测。
      </div>
      <OptionRow v-model="draft.attribute_filter_enabled" name="attribute_filter_enabled" label="启用独立出口属性筛选">
        在同出口择优之前执行资格过滤（先筛选、再择优）。豁免节点沿用连通性豁免规则。
      </OptionRow>
      <OptionRow
        v-model="draft.attribute_require_residential"
        name="attribute_require_residential"
        :disabled="!draft.attribute_filter_enabled"
        label="仅保留住宅 IP"
      >
        仅允许 IPPure 明确标注为住宅的出口进入候选；非住宅或住宅属性未知的节点会被过滤。
      </OptionRow>
      <OptionRow
        v-model="draft.attribute_forbid_broadcast"
        name="attribute_forbid_broadcast"
        :disabled="!draft.attribute_filter_enabled"
        label="排除广播 IP"
      >
        仅允许明确标注为非广播的出口进入候选；广播 IP 或广播属性未知的节点会被过滤。
      </OptionRow>
    </section>
  </div>

  <!-- 4. 前置节点 -->
  <section v-show="tab === 'front'" class="panel block-panel">
    <h2><Icon name="merge" />后置检测的前置范围</h2>
    <div class="fields">
      <label class="field wide">选择方式
        <select v-model="draft.front_scope" name="front_scope">
          <option value="all">不限范围，优先 RackNerd</option>
          <option value="country">仅使用指定国家或地区</option>
          <option value="keyword">仅使用名称含指定关键字的节点</option>
        </select>
      </label>
      <label v-if="draft.front_scope === 'keyword'" class="field wide">前置关键字
        <input v-model="draft.front_keywords" name="front_keywords" placeholder="racknerd" spellcheck="false" />
        <small>多个关键字用逗号分隔，原始名称包含任意一个即可，不区分大小写。</small>
      </label>
      <fieldset v-if="draft.front_scope === 'country'" class="field wide">
        <legend>前置国家或地区（已选 {{ draft.front_countries.length }} 项）</legend>
        <p class="hint">优先采用实测出口地区，未取得时按名称判断。仍须符合全局保留地区设置。</p>
        <div class="flex flex-wrap gap-2 mt-3 max-h-64 overflow-y-auto">
          <label v-for="(country, code) in config.available_countries" :key="code" class="protocol">
            <input v-model="draft.front_countries" name="front_countries" type="checkbox" :value="code" />
            {{ country }} <span class="hint">{{ code }}</span>
          </label>
        </div>
      </fieldset>
    </div>
    <p class="info mt-4">所有 HTTP 和静态 TCP 后置只通过范围内的合格前置检测，包括下方加入的自定义候选。没有可用前置时跳过后置检测。链路全部失败时不会改用范围外节点或直连。</p>
    <p class="hint mt-3">RackNerd 按 TUIC、AnyTLS、Hysteria2、VLESS、其他协议的顺序尝试。前置范围不影响普通节点独立发布，也不限制客户端手动切换。</p>
    <h2 class="mt-6">自定义前置</h2>
    <div class="info mt-4">
      <template v-if="config.check_front?.configured">已配置 {{ config.check_front.name }} · {{ config.check_front.type }} · {{ config.check_front.server }}:{{ config.check_front.port }}</template>
      <template v-else>尚未配置自定义前置</template>
    </div>
    <OptionRow v-model="draft.check_front_enabled" :disabled="draft.clearFront" name="check_front_enabled" label="加入自定义前置候选">
      名称未识别或地区不符时仍可参与检测。按本轮出口 IP 归属复核，未取得归属时按配置中的 name 判断。通过地区和协议筛选后才能作为前置验证后置链路。
    </OptionRow>
    <label class="field mt-5">前置节点 JSON
      <textarea v-model="draft.frontJson" name="frontJson" :disabled="draft.clearFront" rows="5" maxlength="8192" spellcheck="false" placeholder="填写一个完整的 Clash 节点对象，留空保持不变"></textarea>
      <small>HTTP 节点只能作为后置。已保存的密码不会回显。</small>
    </label>
    <label v-if="config.check_front?.configured" class="flex items-center gap-2 mt-4 error-text">
      <input v-model="draft.clearFront" name="clearFront" type="checkbox" />保存时清除已配置的前置并关闭开关
    </label>
  </section>
</template>

<style scoped>
.mode-card {
  display: flex;
  align-items: flex-start;
  gap: 11px;
  padding: 12px 14px;
  border: 1px solid var(--line);
  border-radius: 10px;
  background: var(--surface-subtle);
  cursor: pointer;
  transition: border-color .14s, background-color .14s;
}
.mode-card input {
  margin-top: 3px;
  flex: none;
}
.mode-card:hover {
  border-color: var(--green-border);
}
.mode-card.selected {
  border-color: var(--green);
  background: var(--green-soft);
}
</style>
