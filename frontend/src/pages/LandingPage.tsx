import { useRef, useState, type KeyboardEvent } from 'react';
import { Activity, ArrowRight, ChevronDown, CircleCheck, Crosshair, FileCheck2, Play, Radar, Server, ShieldCheck } from 'lucide-react';
import { Link } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import './product-web.css';

const features = [
  {
    icon: Activity,
    title: 'Pantau kesehatan server',
    description: 'Lihat server aktif atau offline beserta penggunaan CPU, memori, dan penyimpanan. Agen mulai dalam mode baca saja.',
  },
  {
    icon: Radar,
    title: 'Tentukan temuan mana yang perlu ditangani',
    description: 'Tinjau tingkat keparahan dan skor risiko, ubah status tindak lanjut, serta baca panduan perbaikan yang tersedia.',
  },
  {
    icon: Crosshair,
    title: 'Periksa aset dan aplikasi',
    description: 'Verifikasi kepemilikan sebelum memindai web, jaringan, dan API. Tinjau juga hasil analisis statis APK atau IPA.',
  },
  {
    icon: FileCheck2,
    title: 'Siapkan laporan kepatuhan',
    description: 'Buat dan unduh laporan PDF untuk UU PDP, ISO 27001, dan OJK/BI sesuai akses dan paket organisasi.',
  },
];

const steps = [
  ['Hubungkan aset', 'Daftarkan agen server atau verifikasi kepemilikan aset yang ingin dipantau.'],
  ['Tinjau temuan', 'Periksa risiko, status server, dan temuan yang perlu ditangani lebih dulu.'],
  ['Catat tindak lanjut', 'Perbarui status temuan dan siapkan laporan untuk anggota tim yang berwenang.'],
];

const questions = [
  ['Apakah saya perlu memasang agen?', 'Untuk memantau CPU, memori, dan penyimpanan server, pasang agen KawalOps di server yang Anda kelola. Agen mulai dalam mode baca saja.'],
  ['Apakah saya bisa memindai aset apa saja?', 'Pemindaian eksternal tersedia untuk aset yang kepemilikannya sudah Anda verifikasi melalui DNS, HTTP, atau agen aktif.'],
  ['Siapa yang bisa mengunduh laporan?', 'Anggota dengan izin laporan dapat mengunduh PDF yang tersedia pada paket organisasinya.'],
];

const previewTabs = [
  { id: 'findings', label: 'Temuan', icon: Radar },
  { id: 'servers', label: 'Server', icon: Server },
  { id: 'reports', label: 'Laporan', icon: FileCheck2 },
] as const;

const reportFrameworks = [
  { name: 'UU PDP', purpose: 'Tinjau ringkasan temuan terkait perlindungan data pribadi.' },
  { name: 'ISO 27001', purpose: 'Tinjau temuan teknis yang dipetakan ke kontrol keamanan informasi.' },
  { name: 'OJK/BI', purpose: 'Tinjau temuan teknis yang relevan untuk penelaahan di sektor keuangan.' },
];

const sampleServers = [
  { id: 'api', name: 'API produksi', cpu: [31, 44, 38, 51, 40, 58, 64, 46, 53, 49, 65, 56] },
  { id: 'web', name: 'Web publik', cpu: [14, 28, 22, 30, 19, 35, 47, 31, 27, 33, 21, 32] },
];

export function ProductBrand() {
  return (
    <Link to="/" className="product-brand" aria-label="KawalOps, beranda">
      <span className="product-brand-mark"><ShieldCheck aria-hidden="true" size={22} /></span>
      KawalOps
    </Link>
  );
}

function ProductPreview() {
  const [tab, setTab] = useState(0);
  const [inProgress, setInProgress] = useState(false);
  const [server, setServer] = useState(sampleServers[0]);
  const [report, setReport] = useState(reportFrameworks[0]);
  const tabButtons = useRef<Array<HTMLButtonElement | null>>([]);

  const activeTab = previewTabs[tab].id;

  function moveTab(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    const length = previewTabs.length;
    const options: Record<string, number> = {
      ArrowLeft: (index + length - 1) % length,
      ArrowRight: (index + 1) % length,
      Home: 0,
      End: length - 1,
    };
    const next = options[event.key];
    if (typeof next !== 'number') return;
    event.preventDefault();
    setTab(next);
    tabButtons.current[next]?.focus();
  }

  return (
    <figure id="demo" tabIndex={-1} className="product-preview">
      <figcaption>
        <span><Play size={16} aria-hidden="true" /> Demo KawalOps</span>
        <span className="product-preview-label">Data contoh</span>
      </figcaption>
      <div role="tablist" aria-label="Skenario demo" className="product-preview-tabs">
        {previewTabs.map(({ id, label, icon: Icon }, index) => (
          <button key={id} type="button" role="tab" id={`demo-tab-${id}`} aria-controls={`demo-panel-${id}`}
            aria-selected={index === tab} tabIndex={index === tab ? 0 : -1}
            ref={(node) => { tabButtons.current[index] = node; }}
            onClick={() => setTab(index)} onKeyDown={(event) => moveTab(event, index)}>
            <Icon size={16} aria-hidden="true" /> {label}
          </button>
        ))}
      </div>
      <div id="demo-panel-findings" role="tabpanel" aria-labelledby="demo-tab-findings" hidden={activeTab !== 'findings'} className="product-preview-body">
        <h2 className="product-preview-title">Temuan yang butuh tindakan</h2>
        <article className="product-demo-item">
          <div className="product-preview-event">
            <span className="product-preview-severity">Tinggi</span>
            <span className={inProgress ? 'product-demo-state is-active' : 'product-demo-state'} role="status">
              {inProgress ? 'Sedang ditangani' : 'Terbuka'}
            </span>
          </div>
          <p className="product-demo-item-title">Paket sistem perlu diperbarui</p>
          <p className="product-demo-copy">API produksi · Skor risiko 8,2/10</p>
        </article>
        <button type="button" className="product-demo-action" onClick={() => setInProgress(!inProgress)}>
          <CircleCheck size={18} aria-hidden="true" />
          {inProgress ? 'Kembalikan status awal' : 'Tandai sedang ditangani'}
        </button>
      </div>
      <div id="demo-panel-servers" role="tabpanel" aria-labelledby="demo-tab-servers" hidden={activeTab !== 'servers'} className="product-preview-body">
        <h2 className="product-preview-title">Kesehatan server</h2>
        <label className="product-demo-control">Pilih server contoh
          <select value={server.id} onChange={(event) => {
            const selected = sampleServers.find(({ id }) => id === event.target.value);
            if (selected) setServer(selected);
          }}>
            {sampleServers.map(({ id, name }) => <option key={id} value={id}>{name}</option>)}
          </select>
        </label>
        <div className="product-preview-activity">
          <div className="product-preview-activity-heading"><Activity size={16} aria-hidden="true" /> Penggunaan CPU <strong>{server.cpu.at(-1)}%</strong></div>
          <div className="product-preview-chart" aria-hidden="true">
            {server.cpu.map((height, index) => <span key={index} style={{ height: height + '%' }} />)}
          </div>
        </div>
      </div>
      <div id="demo-panel-reports" role="tabpanel" aria-labelledby="demo-tab-reports" hidden={activeTab !== 'reports'} className="product-preview-body">
        <h2 className="product-preview-title">Ringkasan laporan</h2>
        <label className="product-demo-control">Pilih kerangka laporan
          <select value={report.name} onChange={(event) => {
            const selected = reportFrameworks.find(({ name }) => name === event.target.value);
            if (selected) setReport(selected);
          }}>
            {reportFrameworks.map(({ name }) => <option key={name}>{name}</option>)}
          </select>
        </label>
        <article className="product-demo-item" aria-live="polite">
          <p className="product-demo-item-title">Laporan {report.name}</p>
          <p className="product-demo-copy">{report.purpose}</p>
        </article>
      </div>
    </figure>
  );
}

export function LandingPage() {
  const { token } = useAuth();
  const action = token ? { to: '/dashboard', label: 'Buka dasbor' } : { to: '/daftar', label: 'Daftar organisasi' };

  return (
    <div className="product-site">
      <a href="#tentang" className="sr-only focus:not-sr-only focus:fixed focus:z-50 focus:bg-white focus:p-4">
        Ke konten utama
      </a>
      <header className="product-header">
        <div className="product-container product-header-inner">
          <ProductBrand />
          <nav aria-label="Navigasi situs">
            <a href="#fitur" className="product-section-link">Fitur</a>
            <a href="#demo" className="product-section-link">Demo</a>
            <Link to={token ? '/dashboard' : '/masuk'} className="product-button product-button-outline">
              {token ? 'Dasbor' : 'Masuk'}
            </Link>
          </nav>
        </div>
      </header>

      <main id="tentang" tabIndex={-1}>
        <section className="product-hero-band" aria-labelledby="judul-produk">
          <div className="product-hero product-container">
            <div className="product-hero-copy">
              <h1 id="judul-produk">Tahu risiko mana yang perlu ditangani dulu.</h1>
              <p>KawalOps membantu tim TI dan keamanan memantau server, memprioritaskan kerentanan, dan menyiapkan laporan kepatuhan dari satu tempat.</p>
              <div className="product-actions">
                <a href="#demo" className="product-button product-button-primary"><Play size={17} aria-hidden="true" /> Coba demo</a>
                <Link to={action.to} className="product-button product-button-outline">
                  {action.label}<ArrowRight size={17} aria-hidden="true" />
                </Link>
              </div>
            </div>
            <ProductPreview />
          </div>
        </section>

        <section id="fitur" className="product-feature-section" aria-labelledby="judul-fitur">
          <div className="product-container">
            <h2 id="judul-fitur">Dari memantau sampai menindaklanjuti</h2>
            <div className="product-feature-grid">
              {features.map(({ icon: Icon, title, description }) => (
                <article key={title}>
                  <span className="product-feature-icon"><Icon aria-hidden="true" size={23} /></span>
                  <h3>{title}</h3>
                  <p>{description}</p>
                </article>
              ))}
            </div>
          </div>
        </section>

        <section id="cara-kerja" className="product-container product-workflow" aria-labelledby="judul-cara-kerja">
          <h2 id="judul-cara-kerja">Cara kerja KawalOps</h2>
          <ol>
            {steps.map(([title, description]) => (
              <li key={title}><h3>{title}</h3><p>{description}</p></li>
            ))}
          </ol>
          <Link to={action.to} className="product-button product-button-primary">{action.label}<ArrowRight size={18} aria-hidden="true" /></Link>
        </section>

        <section className="product-questions-section" aria-labelledby="judul-pertanyaan">
          <div className="product-container product-questions">
            <h2 id="judul-pertanyaan">Sebelum Anda mulai</h2>
            <div>
              {questions.map(([question, answer]) => (
                <details key={question}>
                  <summary>{question}<ChevronDown size={19} aria-hidden="true" /></summary>
                  <p>{answer}</p>
                </details>
              ))}
            </div>
          </div>
        </section>
      </main>

      <footer className="product-footer">
        <div className="product-container">
          <ProductBrand />
          <Link to={token ? '/dashboard' : '/masuk'}>{token ? 'Buka dasbor' : 'Masuk ke akun'}</Link>
        </div>
      </footer>
    </div>
  );
}
