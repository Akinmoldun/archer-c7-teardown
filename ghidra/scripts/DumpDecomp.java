// Ghidra script: dump functions and decompile ones that reference interesting strings.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.address.Address;
import java.io.PrintWriter;
import java.util.*;

public class DumpDecomp extends GhidraScript {
    static final String[] KW = {
        "popen","system","exec","socket","bind","listen","accept","recv","send",
        "upgrade","firmware","token","auth","password","session","/tmp/","/var/",
        "http","diag","ping","traceroute","nvram","uci","ubus","cmd","backup",
        "redirect","config","wan","lan","port","ssid","wps","cloud","serial"
    };

    public void run() throws Exception {
        String outDir = System.getenv("TEARDOWN_OUT");
        if (outDir == null) outDir = ".";
        String outPath = outDir + "/tmpServer_decomp.txt";
        String idxPath = outDir + "/tmpServer_index.txt";
        PrintWriter out = new PrintWriter(outPath);
        PrintWriter idx = new PrintWriter(idxPath);

        DecompInterface ifc = new DecompInterface();
        ifc.toggleCCode(true);
        ifc.toggleSyntaxTree(true);
        ifc.openProgram(currentProgram);

        FunctionManager fm = currentProgram.getFunctionManager();
        int total = 0, emitted = 0;
        for (Function f : fm.getFunctions(true)) {
            total++;
            Set<String> hits = new TreeSet<>();
            Listing lst = currentProgram.getListing();
            InstructionIterator ii = lst.getInstructions(f.getBody(), true);
            while (ii.hasNext()) {
                Instruction ins = ii.next();
                Reference[] refs = ins.getReferencesFrom();
                for (Reference r : refs) {
                    Data d = lst.getDataContaining(r.getToAddress());
                    if (d != null && d.getValue() instanceof String) {
                        String s = ((String) d.getValue()).toLowerCase();
                        for (String k : KW) {
                            if (s.contains(k)) { hits.add(k); break; }
                        }
                    }
                }
            }
            idx.printf("0x%08x %6d %s %s%n", f.getEntryPoint().getOffset(), f.getBody().getNumAddresses(), f.getName(), hits);
            if (!hits.isEmpty() || f.getName().equals("main") || f.getName().equals("entry")) {
                DecompileResults res = ifc.decompileFunction(f, 60, monitor);
                if (res != null && res.decompileCompleted()) {
                    out.println("/* ===== " + f.getName() + " @ 0x" + Long.toHexString(f.getEntryPoint().getOffset()) + " hits=" + hits + " ===== */");
                    out.println(res.getDecompiledFunction().getC());
                    out.flush();
                    emitted++;
                }
            }
        }
        idx.println("TOTAL=" + total + " EMITTED=" + emitted);
        idx.close();
        out.close();
        println("DumpDecomp done total=" + total + " emitted=" + emitted);
    }
}
