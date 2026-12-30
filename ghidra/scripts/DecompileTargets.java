import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.address.Address;
import java.io.PrintWriter;
import java.util.*;

public class DecompileTargets extends GhidraScript {
    public void run() throws Exception {
        long[] targets = {0x40bebcL, 0x40b97cL, 0x40b8d4L, 0x40bb4cL, 0x40d408L, 0x40c854L, 0x40c168L, 0x40d430L, 0x40d448L, 0x40d450L, 0x40d4a0L, 0x40d484L};
        long[] callTargets = {0x401e70L, 0x401ff0L, 0x401c80L, 0x40d040L, 0x40c854L};
        Set<Long> ctset = new HashSet<>();
        for (long t : callTargets) ctset.add(t);
        String outDir = System.getenv("TEARDOWN_OUT");
        if (outDir == null) outDir = ".";
        String outPath = outDir + "/tmpServer_targets.txt";
        PrintWriter out = new PrintWriter(outPath);
        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);
        FunctionManager fm = currentProgram.getFunctionManager();
        Listing lst = currentProgram.getListing();
        for (long t : targets) {
            Function f = fm.getFunctionAt(toAddr(t));
            if (f == null) { out.println("NO FUNC at 0x" + Long.toHexString(t)); continue; }
            out.println("/* ===== " + f.getName() + " @ 0x" + Long.toHexString(t) + " ===== */");
            DecompileResults res = ifc.decompileFunction(f, 90, monitor);
            if (res != null && res.decompileCompleted()) out.println(res.getDecompiledFunction().getC());
            out.flush();
        }
        // all callers of socket/bind/listen/server entry and callers' callers
        Set<Long> seen = new HashSet<>();
        for (Function f : fm.getFunctions(true)) {
            InstructionIterator ii = lst.getInstructions(f.getBody(), true);
            while (ii.hasNext()) {
                Instruction ins = ii.next();
                for (Reference r : ins.getReferencesFrom()) {
                    if ((r.getReferenceType().isCall() || r.getReferenceType().isJump()) && ctset.contains(r.getToAddress().getOffset())) {
                        long fo = f.getEntryPoint().getOffset();
                        if (seen.add(fo)) {
                            out.println("/* CALLER " + f.getName() + " @ 0x" + Long.toHexString(fo) + " -> 0x" + Long.toHexString(r.getToAddress().getOffset()) + " */");
                            DecompileResults res = ifc.decompileFunction(f, 90, monitor);
                            if (res != null && res.decompileCompleted()) out.println(res.getDecompiledFunction().getC());
                            out.flush();
                        }
                    }
                }
            }
        }
        out.close();
        println("DecompileTargets done");
    }
}
