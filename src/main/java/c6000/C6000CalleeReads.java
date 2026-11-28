// SPDX-License-Identifier: Apache-2.0
package c6000;

import java.util.*;

import ghidra.program.model.address.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.pcode.*;
import ghidra.util.task.TaskMonitor;

/**
 * The registers a function's code uses before writing them, under the exact pipeline: a source is read at
 * its phase (E1, or E2..E4 for the multicycle reads, SPRUFE8B 4.2) and a write kills a later read only from
 * its landing, so a read in a delay slot or in the writing packet sees the old value (SPRUFE8B 3.5).
 * Paths follow the hardware: a branch lands six cycles after issue and cuts a multicycle NOP; every unknown
 * predicate is forked on, so on a path a predicated instruction runs or not. A landing on a function entry is
 * a call: every write in flight lands first, the callee's uses not yet written become ours, its must-write
 * set (call-clobbered part) is written after, and the path resumes at B3 (TI EABI, SPRAB89 3.2).
 * Uses narrow reads by value flow: an input counts only where its value (in its register, a copy made by MV,
 * or an STW spill to a known frame slot reloaded by LDW/LDDW) reaches a read other than a spill or a copy;
 * a frame address read as a value, or held at a call in a register the callee uses, makes every spill a use.
 * An unknown register branch, flow into undecodable bytes, an instruction without a phase model, or a callee
 * with no set gives no set. Recursion iterates to a fixpoint.
 */
public final class C6000CalleeReads {
    static final int INF=255,LIMIT=20000,B3=35,B15=47;
    /** TI EABI argument registers in order (SPRAB89 3.3): A4 B4 A6 B6 A8 B8 A10 B10 A12 B12. */
    static final int[] ARGS={4,36,6,38,8,40,10,42,12,44};
    static final long ALL=-1L;
    /** Call-clobbered (SPRAB89 3.2): A0-A9, A16-A31, B0-B2, B4-B9, B16-B31. B3 is the link. */
    static final long CLOB=span(0,9)|span(16,31)|span(32,34)|span(36,41)|span(48,63);
    private static final Set<String> FRAME_OPS=Set.of("MV","ADD","SUB","ADDAB","ADDAH","ADDAW","SUBAB","SUBAH","SUBAW","ADDK");
    private static final Map<String,Integer> SIZE=Map.ofEntries(Map.entry("LDB",1),Map.entry("LDBU",1),Map.entry("LDH",2),Map.entry("LDHU",2),
        Map.entry("LDW",4),Map.entry("LDNW",4),Map.entry("LDDW",8),Map.entry("LDNDW",8),Map.entry("STB",1),Map.entry("STH",2),Map.entry("STW",4),
        Map.entry("STNW",4),Map.entry("STDW",8),Map.entry("STNDW",8));
    // two runs with every frame address moved by DX and the entry link by DY: an output that moves by DX is a frame address
    private static final long X1=0x10000000L,DX=0x20000000L,Y1=0x60000000L,DY=0x08000000L,M32=0xffffffffL;

    private static long span(int a,int b){long m=0;for(int k=a;k<=b;k++)m|=1L<<k;return m;}
    private static long bit(int g){return 1L<<g;}

    /** A register value: a constant, an offset from the entry SP, or the entry B3. */
    record Val(int kind,long v){
        static final int K=0,F=1,E=2;
        static final Val ENTRY=new Val(E,0),PENDING=new Val(3,0);
        static Val k(long v){return new Val(K,v&M32);}
        static Val f(long d){return new Val(F,d);}
    }
    /** uses is null when unknown (why says why); readsFrame: the code may load from its caller's frame. */
    public record Summary(Long uses,long own,long mustw,Long maywrite,boolean readsFrame,String why){
        public boolean known(){return why==null;}
    }
    private static final Summary OPT=new Summary(0L,0L,ALL,0L,false,null);   // the fixpoint's start

    private static final class Unknown extends Exception {
        final String why;final Long where;
        Unknown(String why,Long where){super(why,null,false,false);this.why=why;this.where=where;}
    }
    private record Eff(int[] rg,int[] ro,int[] wg,int[] wl,long wmask){}
    private record Pk(List<C6000PipelineCompiler.Insn> ins,Long next,int cyc,String bad){}
    private record Pend(int land,Val val){}
    private record Br(int cyc,char kind,Val tgt,long site){}   // t displacement, q register constant, r return, c `B B3` with B3 rewritten
    private record Key(long pc,List<Br> br,long kmask,long ktrue){}
    private record St(int[] tau,Map<Integer,Val> vals,Map<Integer,Pend> pv,Set<Integer> stk,Set<Integer> slots,
            Map<Integer,Integer> alias,Map<Integer,Long> mslot,Map<Integer,Integer> fa){
        @Override public boolean equals(Object o){return o instanceof St s&&Arrays.equals(tau,s.tau)&&vals.equals(s.vals)&&pv.equals(s.pv)&&
            stk.equals(s.stk)&&slots.equals(s.slots)&&alias.equals(s.alias)&&mslot.equals(s.mslot)&&fa.equals(s.fa);}
        @Override public int hashCode(){return Objects.hash(Arrays.hashCode(tau),vals,pv,stk,slots,alias,mslot,fa);}
    }
    private static final Comparator<Br> BR=Comparator.comparingInt(Br::cyc).thenComparing(Br::kind).thenComparingLong(Br::site)
        .thenComparing(b->b.tgt()==null?"":b.tgt().toString());

    private final Program program;
    private final Language language;
    private final Memory memory;
    private final AddressSpace space;
    private final long[] offset=new long[64];
    private final Map<Long,Integer> index=new HashMap<>();
    private final Map<Long,Pk> packets=new HashMap<>();
    private final Map<C6000PipelineCompiler.Insn,Eff> effects=new IdentityHashMap<>();
    private final Map<Long,Summary> table=new HashMap<>();
    private Map<Long,Summary> prev=new HashMap<>();
    private final Set<Long> onstack=new HashSet<>(),provisional=new HashSet<>();
    private TaskMonitor monitor=TaskMonitor.DUMMY;

    public C6000CalleeReads(Program program){
        this.program=program;language=program.getLanguage();memory=program.getMemory();
        space=program.getAddressFactory().getDefaultAddressSpace();
        Arrays.fill(offset,-1);
        for(int k=0;k<32;k++)for(int side=0;side<2;side++){
            Register r=program.getRegister((side==0?"A":"B")+k);
            if(r!=null){offset[k+32*side]=r.getAddress().getOffset();index.put(r.getAddress().getOffset(),k+32*side);}
        }
    }

    /** Summaries of {@code entries}, their callees included, iterated to a fixpoint over recursion. */
    public Map<Long,Summary> run(Collection<Long> entries,TaskMonitor monitor){
        this.monitor=monitor;
        for(long e:entries){if(monitor.isCancelled())break;summary(e);}
        for(int round=0;round<50&&!provisional.isEmpty()&&!monitor.isCancelled();round++){
            var old=new HashMap<>(table);provisional.clear();prev=new HashMap<>(table);
            for(long e:new ArrayList<>(table.keySet())){onstack.add(e);table.put(e,analyse(e));onstack.remove(e);}
            if(table.equals(old))break;
        }
        return Collections.unmodifiableMap(table);
    }

    /** Register names in a set, A0..A31 then B0..B31. */
    public static String names(long regs){
        var out=new StringJoiner(",");
        for(int g=0;g<64;g++)if((regs&bit(g))!=0)out.add((g<32?"A":"B")+(g%32));
        return out.toString();
    }

    private Summary summary(long e){
        var s=table.get(e);if(s!=null)return s;
        if(onstack.contains(e)){provisional.add(e);return prev.getOrDefault(e,OPT);}
        onstack.add(e);
        try{s=analyse(e);}finally{onstack.remove(e);}
        table.put(e,s);return s;
    }

    private boolean isFunction(long pc){return program.getFunctionManager().getFunctionAt(space.getAddress(pc))!=null;}

    // -- decode
    private C6000PipelineCompiler.Insn insn(long pc)throws Exception{
        var at=space.getAddress(pc);
        var ins=C6000PipelineCompiler.parse(program,at,context->{});
        String name=C6000PipelineCompiler.base(ins);
        if(name.equals("IDLE")){
            var p=predicate(ins);
            return new C6000PipelineCompiler.Insn(ins,name,new PcodeOp[0],List.of(),List.of(),1,1,List.of(),-1,1,false,false,p==null?null:p.getKey(),p!=null&&p.getValue());
        }
        return C6000PipelineCompiler.describe(program,ins,IllegalArgumentException::new);
    }
    private Map.Entry<Register,Boolean> predicate(Instruction ins){
        var m=java.util.regex.Pattern.compile("\\[(!?)([AB][012])\\]").matcher(ins.getMnemonicString());
        return m.find()?Map.entry(program.getRegister(m.group(2)),!m.group(1).isEmpty()):null;
    }

    private Pk packet(long pc){
        if(packets.containsKey(pc))return packets.get(pc);
        Pk pk;
        if(!memory.getAllInitializedAddressSet().contains(space.getAddress(pc)))pk=null;
        else try{
            var list=new ArrayList<C6000PipelineCompiler.Insn>();
            var i=insn(pc);
            while(i.name().equals("CPKT"))i=insn(C6000PipelineCompiler.after(program,i.instruction()));
            while(true){
                list.add(i);
                if(list.size()>8)throw new IllegalArgumentException("oversized execute packet");
                if(!C6000ExecutionPackets.parallelWithNext(program,i.instruction()))break;
                i=insn(C6000PipelineCompiler.after(program,i.instruction()));
            }
            int cyc=1;for(var x:list)cyc=Math.max(cyc,x.span());
            long next=C6000PipelineCompiler.after(program,list.get(list.size()-1).instruction());
            pk=new Pk(List.copyOf(list),memory.getAllInitializedAddressSet().contains(space.getAddress(next))?next:null,cyc,null);
            for(var x:list)eff(x);
        }catch(Exception e){pk=new Pk(List.of(),null,1,String.valueOf(e.getMessage()));}
        packets.put(pc,pk);return pk;
    }

    private long words(Varnode v){
        long m=0;if(!v.isRegister())return 0;
        for(long k=v.getOffset()&~3L;k<v.getOffset()+v.getSize();k+=4){Integer g=index.get(k);if(g!=null)m|=bit(g);}
        return m;
    }
    private int gpr(Register r){return r==null?-1:index.getOrDefault(r.getAddress().getOffset(),-1);}

    /** Each source register read (with its read offset: E1 = 0) before the instruction writes it, and each write's landing. */
    private Eff eff(C6000PipelineCompiler.Insn i){
        var e=effects.get(i);if(e!=null)return e;
        var raw=i.raw();long written=0;var reads=new TreeMap<Integer,Integer>();
        for(int n=0;n<raw.length;n++){
            if(n==i.guard())continue;
            for(var v:raw[n].getInputs()){
                long m=words(v)&~written;
                for(int g=0;g<64;g++)if((m&bit(g))!=0){
                    int o=0;for(var r:i.reads())if(r.offset()==offset[g])o=r.first()-1;
                    reads.merge(g,o,Math::min);
                }
            }
            if(raw[n].getOutput()!=null)written|=words(raw[n].getOutput());
        }
        var wg=new ArrayList<Integer>();var wl=new ArrayList<Integer>();long wm=0;
        for(var d:i.outputs())for(int g=0;g<64;g++)if(offset[g]>=0&&d.offset()<offset[g]+4&&offset[g]<d.offset()+d.size()){wg.add(g);wl.add(d.phase());wm|=bit(g);}
        e=new Eff(reads.keySet().stream().mapToInt(x->x).toArray(),reads.values().stream().mapToInt(x->x).toArray(),
            wg.stream().mapToInt(x->x).toArray(),wl.stream().mapToInt(x->x).toArray(),wm);
        effects.put(i,e);return e;
    }

    // -- values: the instruction's raw p-code run on the known values (Ghidra's integer p-code arithmetic)
    private record Ev(Map<Integer,Val> out,Val address){}
    private Ev values(C6000PipelineCompiler.Insn i,Eff e,Map<Integer,Val> vals){
        var out=new HashMap<Integer,Val>();for(int g:e.wg())out.put(g,null);
        if(i.raw().length==0||Set.of("B","BNOP","NOP").contains(i.name()))return new Ev(out,null);
        var kc=new ArrayList<long[]>();var k1=new ArrayList<long[]>();var k2=new ArrayList<long[]>();boolean sym=false;long seen=0;
        for(int g:e.rg()){
            var x=vals.get(g);if(x==null)continue;seen|=bit(g);
            switch(x.kind()){
                case Val.K->{long[] c={offset[g],4,x.v()};kc.add(c);k1.add(c);k2.add(c);}
                case Val.F->{sym=true;k1.add(new long[]{offset[g],4,(X1+x.v())&M32});k2.add(new long[]{offset[g],4,(X1+DX+x.v())&M32});}
                case Val.E->{sym=true;k1.add(new long[]{offset[g],4,Y1});k2.add(new long[]{offset[g],4,Y1+DY});}
                default->{}
            }
        }
        // the path runs it: [!R] says R is zero, [R] only that it is not, so an output that depends on which nonzero value is unknown
        List<long[]> k0=null;
        if(i.predicate()!=null&&(seen&bit(gpr(i.predicate())))==0){
            long at=i.predicate().getAddress().getOffset();long[] p={at,4,i.inverted()?0:1};
            if(!i.inverted()){k0=new ArrayList<>(k1);k0.add(new long[]{at,4,0xfffffffeL});}
            kc.add(p);k1.add(p);k2.add(p);
        }
        var r1=run(i,k1);var r0=k0==null?null:run(i,k0);
        var r2=sym?run(i,k2):null;var rc=sym?run(i,kc):null;   // known without the frame and link values: a constant
        boolean copy=copyOf(i)!=null;
        for(int g:e.wg()){Long a=r1.register(offset[g],4);
            if(r0!=null&&!Objects.equals(a,r0.register(offset[g],4)))continue;
            Long c=rc==null?null:rc.register(offset[g],4);
            out.put(g,c!=null?Val.k(c):classify(a,r2==null?null:r2.register(offset[g],4),sym,copy));}
        Long a1=first(r1);
        if(r0!=null&&!Objects.equals(a1,first(r0)))a1=null;
        Val address=a1==null?null:rc!=null&&first(rc)!=null?Val.k(first(rc)):classify(a1,r2==null?null:first(r2),sym,false);
        return new Ev(out,address);
    }
    private C6000LoopCounterProof.Run run(C6000PipelineCompiler.Insn i,List<long[]> known){return C6000LoopCounterProof.run(language,i.raw(),known);}
    private static Long first(C6000LoopCounterProof.Run r){return r.addresses().isEmpty()?null:r.addresses().get(0);}
    private static Val classify(Long a,Long b,boolean sym,boolean copy){
        if(a==null)return null;
        if(!sym)return Val.k(a);
        if(b==null)return null;
        long d=(b-a)&M32;
        if(d==DX)return Val.f((int)((a-X1)&M32));
        if(d==DY&&(a&M32)==Y1&&copy)return Val.ENTRY;
        return null;
    }

    // -- one entry
    private Summary analyse(long entry){
        if(packet(entry)==null)return new Summary(null,0,0,null,true,"entry-not-in-listing");
        var r=new Walk(entry);
        try{r.go();}
        catch(Unknown u){return new Summary(null,0,0,null,true,u.where==null?u.why:u.why+"@"+String.format("%08x",u.where));}
        long mustw=ALL;boolean any=false;for(long x:r.exits){mustw&=x;any=true;}
        if(!any)mustw=ALL;
        long uown=r.uown;if(r.escape)uown|=r.own;
        if(r.unk!=null)return new Summary(null,r.own,mustw,null,true,"callee:"+String.format("%08x",r.unk));
        return new Summary(r.uses|uown,r.own,mustw,r.mayUnknown?null:r.maywrite,r.readsFrame,null);
    }

    private final class Walk {
        final long entry;
        long own,uown,uses,maywrite;boolean mayUnknown,readsFrame,escape;Long unk;
        final List<Long> exits=new ArrayList<>();
        final Map<Key,St> st=new HashMap<>();
        final LinkedHashSet<Key> work=new LinkedHashSet<>();
        Walk(long entry){this.entry=entry;}

        void merge(Key key,St v){
            var old=st.get(key);
            if(old!=null){
                int[] tau=new int[64];for(int g=0;g<64;g++)tau[g]=Math.max(old.tau()[g],v.tau()[g]);
                var pv=new TreeMap<Integer,Pend>();var keys=new TreeSet<>(old.pv().keySet());keys.addAll(v.pv().keySet());
                for(int g:keys){var a=old.pv().get(g);var b=v.pv().get(g);pv.put(g,Objects.equals(a,b)?a:new Pend(Math.max(a==null?0:a.land(),b==null?0:b.land()),null));}
                var vals=new TreeMap<Integer,Val>();
                for(var x:old.vals().entrySet())if(x.getValue().equals(v.vals().get(x.getKey()))&&!(pv.containsKey(x.getKey())&&pv.get(x.getKey()).val()==null))vals.put(x.getKey(),x.getValue());
                var stk=new TreeSet<>(old.stk());stk.retainAll(v.stk());
                var slots=new TreeSet<>(old.slots());slots.retainAll(v.slots());
                var alias=new TreeMap<>(old.alias());for(var x:v.alias().entrySet())alias.merge(x.getKey(),x.getValue(),Math::max);
                var fa=new TreeMap<>(old.fa());for(var x:v.fa().entrySet())fa.merge(x.getKey(),x.getValue(),Math::max);
                var ms=new TreeMap<>(old.mslot());for(var x:v.mslot().entrySet())ms.merge(x.getKey(),x.getValue(),(p,q)->p|q);
                v=new St(tau,vals,pv,stk,slots,alias,ms,fa);
                if(v.equals(old))return;
            }
            st.put(key,v);work.add(key);
        }

        void go()throws Unknown{
            int[] tau=new int[64];Arrays.fill(tau,INF);
            merge(new Key(entry,List.of(),0,0),new St(tau,new TreeMap<>(Map.of(B3,Val.ENTRY,B15,Val.f(0))),new TreeMap<>(),new TreeSet<>(),
                new TreeSet<>(),new TreeMap<>(),new TreeMap<>(),new TreeMap<>(Map.of(B15,INF))));
            int n=0;
            while(!work.isEmpty()){
                if(monitor.isCancelled())throw new Unknown("cancelled",null);
                var it=work.iterator();var key=it.next();it.remove();
                if(++n>LIMIT)throw new Unknown("limit",key.pc());
                var pk=packet(key.pc());
                if(pk==null)throw new Unknown("fell-off-code",key.pc());
                if(pk.bad()!=null)throw new Unknown("unparsed:"+pk.bad(),key.pc());
                var v=st.get(key);
                long km=key.kmask(),kt=key.ktrue();
                for(var x:v.vals().entrySet()){int g=x.getKey();   // a predicate register holding a known constant is known too
                    if(x.getValue().kind()==Val.K&&isPredicate(g)&&!v.pv().containsKey(g)){km|=bit(g);kt=x.getValue().v()!=0?kt|bit(g):kt&~bit(g);}}
                var need=new TreeSet<Integer>();
                for(var i:pk.ins())if(i.predicate()!=null&&(km&bit(gpr(i.predicate())))==0)need.add(gpr(i.predicate()));
                var order=new ArrayList<>(need);
                for(int combo=0;combo<1<<order.size();combo++){
                    long m=km,t=kt;
                    for(int k=0;k<order.size();k++){m|=bit(order.get(k));if((combo>>(order.size()-1-k)&1)==0)t|=bit(order.get(k));else t&=~bit(order.get(k));}
                    step(key,pk,v,m,t);
                }
            }
        }

        long orig(int[] rt,Map<Integer,Integer> al,int g,int o){
            long m=rt[g]>o?bit(g):0;
            for(var x:al.entrySet())if(x.getKey()/64==g&&x.getValue()>o)m|=bit(x.getKey()%64);
            return m;
        }

        void step(Key key,Pk pk,St v,long km,long kt)throws Unknown{
            var ins=pk.ins();
            boolean[] ex=new boolean[ins.size()];
            for(int k=0;k<ins.size();k++){var i=ins.get(k);ex[k]=i.predicate()==null||((kt&bit(gpr(i.predicate())))!=0)!=i.inverted();}
            int[] nt=v.tau().clone();
            for(int k=0;k<ins.size();k++)if(ex[k]){var e=eff(ins.get(k));for(int w=0;w<e.wg().length;w++)nt[e.wg()[w]]=Math.min(nt[e.wg()[w]],e.wl()[w]);}
            int[] rt=nt;
            var al=v.alias();var fam=v.fa();
            var nal=new TreeMap<>(al);var nms=new TreeMap<>(v.mslot());var nfa=new TreeMap<>(fam);
            var nvals=new TreeMap<>(v.vals());var npv=new TreeMap<>(v.pv());var nstk=new TreeSet<>(v.stk());var nslots=new TreeSet<>(v.slots());
            var pend=new ArrayList<>(key.br());
            for(int k=0;k<ins.size();k++){
                var i=ins.get(k);
                if(i.predicate()!=null){int p=gpr(i.predicate());if(rt[p]>0)own|=bit(p);uown|=orig(rt,al,p,0);}
                if(!ex[k])continue;
                var e=eff(i);var ins0=i.instruction();String name=i.name();
                for(int r=0;r<e.rg().length;r++)if(rt[e.rg()[r]]>e.ro()[r])own|=bit(e.rg()[r]);
                maywrite|=e.wmask();
                boolean ls=i.load()||i.store(),store=i.store();
                int base=ls?baseRegister(ins0,store?1:0):-1;
                boolean infa=ls&&base>=0&&fam.containsKey(base);
                var ev=values(i,e,v.vals());
                Integer off=infa&&ev.address()!=null&&ev.address().kind()==Val.F?(int)ev.address().v():null;
                Register r0=reg(ins0,0);int op0=gpr(r0);
                // a spill: STW of a register, or STDW of a pair, to a known frame slot (the words it stores, {register, byte offset})
                var stored=store?words(r0):List.<int[]>of();long sdata=0;for(var d:stored)sdata|=bit(d[0]);
                boolean spill=(name.equals("STW")&&stored.size()==1||name.equals("STDW")&&stored.size()==2)&&infa&&(sdata&bit(base))==0&&off!=null;
                int[] cp=copyOf(i);   // MV (cl6x and Ghidra spell it ADD 0,src,dst): one register COPY
                boolean copy=cp!=null&&!fam.containsKey(cp[0]);
                int op1=cp==null?-1:cp[1];
                long data=spill?sdata:copy?bit(cp[0]):0;
                for(int r=0;r<e.rg().length;r++)if((data&bit(e.rg()[r]))==0)uown|=orig(rt,al,e.rg()[r],e.ro()[r]);
                int last=gpr(reg(ins0,ins0.getNumOperands()-1));
                boolean farith=false;
                if(FRAME_OPS.contains(name)&&ins0.getNumOperands()>=2&&last>=0)for(int r=0;r<e.rg().length;r++)if(fam.getOrDefault(e.rg()[r],0)>e.ro()[r])farith=true;
                for(int r=0;r<e.rg().length;r++){int g=e.rg()[r];
                    if(fam.getOrDefault(g,0)>e.ro()[r]&&!farith&&!(ls&&g==base&&!(store&&(sdata&bit(g))!=0)))escape=true;}
                Set<Integer> keepfa=farith?Set.of(last):infa?Set.of(base):Set.of();
                for(int w=0;w<e.wg().length;w++){int g=e.wg()[w],land=e.wl()[w];   // an overwrite ends what the register held
                    for(var x:new ArrayList<>(nal.entrySet()))if(x.getKey()/64==g)nal.put(x.getKey(),Math.min(x.getValue(),land));
                    if(nfa.containsKey(g)&&!keepfa.contains(g))nfa.put(g,Math.min(nfa.get(g),land));
                }
                if(farith)nfa.put(last,INF);
                if(copy)for(long m=orig(rt,al,cp[0],0),R=0;R<64;R++)if((m&bit((int)R))!=0)nal.put(op1*64+(int)R,INF);
                var dest=ls&&!store?words(reg(ins0,ins0.getNumOperands()-1)):List.<int[]>of();   // {register, byte offset in the access}
                if((name.equals("LDW")||name.equals("LDDW"))&&infa)    // a reload: what the slot may hold (any spill if the slot is unknown)
                    for(var d:dest)for(var x:v.mslot().entrySet())if(off==null||x.getKey()==off+d[1])
                        for(int R=0;R<64;R++)if((x.getValue()&bit(R))!=0)nal.put(d[0]*64+R,INF);
                int size=SIZE.getOrDefault(name,4);
                if(store&&infa&&off!=null){
                    final int o=off;nms.keySet().removeIf(o2->o-4<o2&&o2<o+size);
                    if(spill)for(var d:stored)nms.merge(o+d[1],orig(rt,al,d[0],0),(p,q)->p|q);
                }
                if(ls&&!store&&infa){if(off==null||off>=0&&!v.stk().contains(off))readsFrame=true;}
                if(e.wg().length==0&&!store)continue;
                var out=ev.out();
                if(ls&&!store&&infa&&off!=null)for(var d:dest)if(v.slots().contains(off+d[1]))out.put(d[0],Val.ENTRY);   // a reload of a saved entry B3
                for(int w=0;w<e.wg().length;w++){int g=e.wg()[w],land=e.wl()[w];var val=out.get(g);
                    if(land<=1){npv.remove(g);if(val==null)nvals.remove(g);else nvals.put(g,val);}
                    else{var o=npv.get(g);npv.put(g,new Pend(Math.max(land,o==null?0:o.land()),o==null?val:null));}
                    if(g==B3)pend.replaceAll(b->b.kind()=='r'?new Br(b.cyc(),'c',b.tgt(),b.site()):b);   // `B B3` is then a call
                    km&=~bit(g);kt&=~bit(g);
                }
                if(store&&infa){
                    if(off==null)nslots.clear();
                    else{
                        nstk.add(off);final int o=off;nslots.removeIf(o2->o-4<o2&&o2<o+size);
                        if(size==4&&op0>=0&&Val.ENTRY.equals(v.vals().get(op0))&&!v.pv().containsKey(op0))nslots.add(off);
                    }
                }
            }
            for(int k=0;k<ins.size();k++){
                var i=ins.get(k);
                if(!ex[k]||!Set.of("B","BNOP","CALLP").contains(i.name()))continue;
                var ins0=i.instruction();long site=ins0.getAddress().getOffset();
                Register reg=reg(ins0,0);Address to=ins0.getNumOperands()>0?ins0.getAddress(0):null;
                if(reg==null&&to!=null){pend.add(new Br(6,'t',Val.k(to.getOffset()),site));continue;}
                if(reg==null)throw new Unknown("branch-target",site);
                int g=gpr(reg);
                Val tv=g>=0&&!v.pv().containsKey(g)?v.vals().get(g):null;
                if(g==B3||reg.getName().equals("IRP")||reg.getName().equals("NRP")||Val.ENTRY.equals(tv))pend.add(new Br(6,'r',g>=0?v.vals().get(B3):null,site));
                else if(tv!=null&&tv.kind()==Val.K)pend.add(new Br(6,'q',tv,site));
                else throw new Unknown("register-branch",site);
            }
            for(var i:ins)if(Set.of("BDEC","BPOS","SPLOOP","SPLOOPD","SPLOOPW","SPKERNEL","SPMASK").contains(i.name()))
                throw new Unknown("unsupported:"+i.name(),i.instruction().getAddress().getOffset());
            pend.sort(BR);
            int d=pk.cyc();for(var b:pend)d=Math.min(d,b.cyc());
            int[] t2=new int[64];for(int g=0;g<64;g++)t2[g]=nt[g]<=d?0:nt[g]==INF?INF:nt[g]-d;
            var land=new ArrayList<Br>();var rest=new ArrayList<Br>();
            for(var b:pend){var b2=new Br(b.cyc()-d,b.kind(),b.tgt(),b.site());(b2.cyc()==0?land:rest).add(b2);}
            for(var x:new ArrayList<>(npv.entrySet())){int g=x.getKey();var p=x.getValue();   // values in flight land
                if(p.land()-d<=0){npv.remove(g);if(p.val()==null)nvals.remove(g);else nvals.put(g,p.val());}
                else npv.put(g,new Pend(p.land()-d,p.val()));
            }
            final int dd=d;
            nal.replaceAll((q,k)->k==INF?INF:k-dd);nal.values().removeIf(k->k<=0);
            nfa.replaceAll((q,k)->k==INF?INF:k-dd);nfa.values().removeIf(k->k<=0);
            var nv=new St(t2,nvals,npv,nstk,nslots,nal,nms,nfa);
            if(land.isEmpty()){
                if(pk.next()==null)throw new Unknown("fell-off-code",ins.get(0).instruction().getAddress().getOffset());
                merge(new Key(pk.next(),List.copyOf(rest),km,kt),nv);return;
            }
            if(land.size()>1)throw new Unknown("two-branches-same-cycle",ins.get(0).instruction().getAddress().getOffset());
            var b=land.get(0);
            if(b.kind()=='r'){
                if(!rest.isEmpty())throw new Unknown("branch-pending-at-return",b.site());
                exits.add(written(t2));return;
            }
            Val nb3=npv.containsKey(B3)?Val.PENDING:nvals.get(B3);
            if(b.kind()=='c'){
                if(!rest.isEmpty())throw new Unknown("branch-pending-at-return",b.site());
                if(b.tgt()!=null&&b.tgt().equals(nb3)){exits.add(written(t2));return;}   // rewritten with the value it held: still a return
                if(npv.containsKey(B3))throw new Unknown("b3-in-flight-at-landing",b.site());
                if(b.tgt()==null||b.tgt().kind()!=Val.K||packet(b.tgt().v())==null)throw new Unknown("b3-call-target-unknown",b.site());
                call(b.tgt().v(),t2,nv,km,kt);return;
            }
            long tgt=b.tgt().v();
            if(packet(tgt)==null)throw new Unknown("branch-out-of-listing",b.site());
            boolean iscall=isFunction(tgt)&&rest.isEmpty();
            if(iscall&&tgt==entry&&Val.ENTRY.equals(nb3))iscall=false;   // own entry, our caller's link
            if(!iscall&&b.kind()=='q'&&rest.isEmpty()&&pk.next()!=null&&Val.k(pk.next()).equals(nb3))iscall=true;   // B3 holds its return point
            if(!iscall){merge(new Key(tgt,List.copyOf(rest),km,kt),nv);return;}
            if(npv.containsKey(B3))throw new Unknown("b3-in-flight-at-landing",b.site());
            if(nb3==null)throw new Unknown("call-b3-unknown",b.site());
            call(tgt,t2,nv,km,kt);
        }

        long written(int[] t2){long m=0;for(int g=0;g<64;g++)if(t2[g]<INF)m|=bit(g);return m;}

        /** The callee's uses not yet written are ours; its must-write (call-clobbered part) and every write in flight (the
         * drain) are written afterwards; resume at B3, or end the path for a tail call or a B3 that is no code. */
        void call(long tgt,int[] t2,St v,long km,long kt){
            var vals=new TreeMap<>(v.vals());
            for(var x:v.pv().entrySet()){if(x.getValue().val()==null)vals.remove(x.getKey());else vals.put(x.getKey(),x.getValue().val());}
            Val nb3=vals.get(B3);
            var cs=summary(tgt);
            long drained=written(t2);
            if(!cs.known()){if(unk==null)unk=tgt;}
            if(cs.uses()!=null){
                long u=cs.uses();uses|=u&~drained;
                for(var x:v.alias().entrySet())if((u&bit(x.getKey()/64))!=0&&x.getValue()==INF)uses|=bit(x.getKey()%64);
            }
            if(cs.uses()==null||cs.readsFrame())for(long m:v.mslot().values())uses|=m;   // it may read our frame: spills are uses
            for(var x:v.fa().entrySet()){int g=x.getKey();
                if(g!=B15&&x.getValue()==INF&&(cs.uses()==null||(cs.uses()&bit(g))!=0))escape=true;}
            long kill=cs.mustw()&CLOB,after=drained|kill;
            if(cs.maywrite()==null)mayUnknown=true;else maywrite|=cs.maywrite();
            if(nb3==null||nb3.kind()!=Val.K||packet(nb3.v())==null){exits.add(after);return;}
            long clob=cs.maywrite()==null?CLOB:(cs.maywrite()&CLOB)|bit(4)|bit(5);   // a value survives what the callee cannot write
            vals.keySet().removeIf(g->(clob&bit(g))!=0);
            var alias=new TreeMap<Integer,Integer>();for(var x:v.alias().entrySet())if(x.getValue()==INF&&(kill&bit(x.getKey()/64))==0)alias.put(x.getKey(),INF);
            var fa=new TreeMap<Integer,Integer>();for(var x:v.fa().entrySet())if(x.getValue()==INF&&(kill&bit(x.getKey()))==0)fa.put(x.getKey(),INF);
            int[] tau=new int[64];for(int g=0;g<64;g++)tau[g]=(after&bit(g))!=0?0:INF;
            merge(new Key(nb3.v(),List.of(),km&~clob,kt&~clob),new St(tau,vals,new TreeMap<>(),v.stk(),v.slots(),alias,v.mslot(),fa));
        }
    }

    /** {source, destination} when the instruction's p-code is one 32-bit register COPY, else null. */
    private int[] copyOf(C6000PipelineCompiler.Insn i){
        int[] r=null;var raw=i.raw();
        for(int n=0;n<raw.length;n++){
            if(n==i.guard())continue;
            var op=raw[n];
            if(r!=null||op.getOpcode()!=PcodeOp.COPY||op.getOutput()==null||op.getOutput().getSize()!=4||op.getInput(0).getSize()!=4)return null;
            int a=op.getInput(0).isRegister()?index.getOrDefault(op.getInput(0).getOffset(),-1):-1,b=op.getOutput().isRegister()?index.getOrDefault(op.getOutput().getOffset(),-1):-1;
            if(a<0||b<0)return null;
            r=new int[]{a,b};
        }
        return r;
    }
    private static Register reg(Instruction i,int k){return k>=0&&k<i.getNumOperands()?i.getRegister(k):null;}
    private boolean isPredicate(int g){return g==0||g==1||g==2||g==32||g==33||g==34;}

    private int baseRegister(Instruction ins,int operand){
        if(operand>=ins.getNumOperands())return -1;
        for(Object o:ins.getOpObjects(operand))if(o instanceof Register r&&gpr(r)>=0)return gpr(r);
        return -1;
    }
    /** {register, byte offset in the access} of a register's words in memory (a pair's low word at the lower address on LE). */
    private List<int[]> words(Register r){
        if(r==null)return List.of();
        if(r.getMinimumByteSize()<=4){int g=gpr(r);return g<0?List.of():List.<int[]>of(new int[]{g,0});}
        String[] parts=r.getName().split("[_:]");
        if(parts.length!=2)return List.of();
        int hi=gpr(program.getRegister(parts[0])),lo=gpr(program.getRegister(parts[1]));
        if(hi<0||lo<0)return List.of();
        boolean be=language.isBigEndian();
        return List.of(new int[]{lo,be?4:0},new int[]{hi,be?0:4});
    }
}
