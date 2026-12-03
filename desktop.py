"""Local desktop interface; no listening socket, external assets or telemetry."""
import json, threading, queue, tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pathlib import Path
from quantumwatch import assess, hostname
from certificates import assess_certificates

def collect(host):
    result=assess(host)
    result['certificate_inventory']=assess_certificates(host)
    return result

def summary(report):
    lines=[report['target'],report['timestamp_utc'],'', 'Hybrid key establishment: '+('demonstrated' if report['finding']=='hybrid_key_establishment_demonstrated' else 'not demonstrated (inconclusive)'), '']
    for p in report['probes']:
        lines.extend([p['offered_group']+': '+p['status'], 'Handshake signature: '+str(p['handshake_signature_type'] or 'not established')])
    inv=report['certificate_inventory']
    lines.extend(['','Server-sent certificate inventory: '+inv['status']])
    if inv.get('reason'):lines.append(inv['reason'])
    for i,c in enumerate(inv['certificates'],1):
        lines.extend(['',f'Certificate {i}', 'Subject: '+str(c['subject']), 'Issuer: '+str(c['issuer']), 'Signature: '+str(c['signature_algorithm']), 'Public key: '+str(c['public_key_algorithm']), 'Valid until: '+str(c['not_after']), 'SHA-256: '+str(c['sha256_fingerprint'])])
    lines.extend(['','LIMITATIONS',*report['limitations'],'Certificate inventory is collected on a separate connection; it is not a reconstructed trust chain.','', 'NEXT STEPS',*report['next_steps']])
    return '\n'.join(lines)

class App:
    def __init__(self,root):
        self.root=root;self.result=None;self.q=queue.Queue()
        root.title('QuantumWatch | Agentic Idaho — development preview')
        root.geometry('920x740');root.minsize(620,480)
        root.configure(bg='#0b1423')
        style=ttk.Style(root);style.theme_use('clam')
        style.configure('TFrame',background='#0b1423')
        style.configure('TLabel',background='#0b1423',foreground='#edf3fb',font=('TkDefaultFont',11))
        style.configure('Title.TLabel',font=('TkDefaultFont',23,'bold'))
        style.configure('TCheckbutton',background='#0b1423',foreground='#edf3fb')
        frame=ttk.Frame(root,padding=20);frame.pack(fill='both',expand=True)
        ttk.Label(frame,text='QUANTUMWATCH',style='Title.TLabel').pack(anchor='w')
        ttk.Label(frame,text='AGENTIC IDAHO  /  Local TLS readiness assessment').pack(anchor='w',pady=(0,18))
        ttk.Label(frame,text='Authorized DNS hostname').pack(anchor='w')
        self.host=ttk.Entry(frame);self.host.pack(fill='x',pady=6)
        self.auth=tk.BooleanVar(value=False)
        ttk.Checkbutton(frame,text='I own this endpoint or have permission to test it.',variable=self.auth).pack(anchor='w',pady=6)
        bar=ttk.Frame(frame);bar.pack(fill='x',pady=8)
        self.start=ttk.Button(bar,text='Assess endpoint',command=self.begin);self.start.pack(side='left')
        self.save=ttk.Button(bar,text='Export JSON',command=self.export,state='disabled');self.save.pack(side='left',padx=8)
        self.status=ttk.Label(frame,text='Ready — no network requests made.');self.status.pack(anchor='w',pady=6)
        output=ttk.Frame(frame);output.pack(fill='both',expand=True)
        self.text=tk.Text(output,wrap='word',bg='#132238',fg='#edf3fb',padx=12,pady=12,state='disabled')
        scrollbar=ttk.Scrollbar(output,command=self.text.yview);self.text.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side='right',fill='y');self.text.pack(side='left',fill='both',expand=True)
        ttk.Label(frame,text='Local processing • No account • Not a security certification').pack(anchor='w',pady=(10,0))
    def display(self,text):
        self.text.configure(state='normal');self.text.delete('1.0','end');self.text.insert('end',text);self.text.configure(state='disabled')
    def begin(self):
        if not self.auth.get():messagebox.showwarning('Permission required','Confirm authorization first.');return
        try: host=hostname(self.host.get())
        except ValueError as e:messagebox.showerror('Invalid target',str(e));return
        self.result=None;self.save.configure(state='disabled');self.start.configure(state='disabled')
        self.status.configure(text='Assessing endpoint…');self.display('')
        def worker():
            try:self.q.put((True,collect(host)))
            except Exception as e:self.q.put((False,str(e)))
        threading.Thread(target=worker,daemon=True).start();self.root.after(100,self.poll)
    def poll(self):
        try:ok,value=self.q.get_nowait()
        except queue.Empty:self.root.after(100,self.poll);return
        self.start.configure(state='normal')
        if ok:
            self.result=value;self.display(summary(value));self.status.configure(text='Assessment complete — review scope and limitations.');self.save.configure(state='normal')
        else:self.status.configure(text='Assessment failed — no readiness conclusion.');self.display(value)
    def export(self):
        if self.result is None:return
        path=filedialog.asksaveasfilename(defaultextension='.json',filetypes=[('JSON report','*.json')],confirmoverwrite=False)
        if not path:return
        try:
            with Path(path).open('x',encoding='utf-8') as f:json.dump(self.result,f,indent=2)
        except OSError as e:messagebox.showerror('Export failed',str(e));return
        self.status.configure(text='Report exported.')
if __name__=='__main__':
    root=tk.Tk();App(root);root.mainloop()
