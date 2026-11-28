// SPDX-License-Identifier: Apache-2.0
package c6000;

import java.util.*;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Undefined4DataType;
import ghidra.program.model.data.Undefined8DataType;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Gives each function whose signature is still the default the TI EABI argument registers its code uses
 * (C6000CalleeReads), up to the last one used: A4 B4 A6 B6 A8 B8 A10 B10 A12 B12 (SPRAB89 3.3), a slot whose
 * odd register is also used as a pair. The return stays undefined. Signatures set by hand, by an importer or
 * by another analyzer are left alone, and so is a function whose code the analysis cannot follow.
 */
public class C6000ArgumentAnalyzer extends AbstractAnalyzer {
	public C6000ArgumentAnalyzer() {
		super("C6000 Argument Registers",
			"Sets each default-signature function's parameters to the argument registers its code uses " +
				"before writing them, delay slots and callees included",
			AnalyzerType.FUNCTION_ANALYZER);
		setDefaultEnablement(true);
		setPriority(AnalysisPriority.LOW_PRIORITY);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return C6000PacketContext.isC6000(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		int applied = apply(program, monitor);
		if (applied > 0) Msg.info(this, getName() + "> " + applied + " signature(s)");
		return true;
	}

	/** Marks the functions whose signature this analyzer set, so a later run may update them. */
	static final String MARK = "C6000 Argument Registers";

	/**
	 * Set the parameters of every function whose signature is the default, or is still the one this analyzer set,
	 * and that the analysis has a set for; returns how many changed.
	 */
	public static int apply(Program program, TaskMonitor monitor) throws CancelledException {
		var functions = new ArrayList<Function>();
		for (Function f : program.getFunctionManager().getFunctions(true)) functions.add(f);
		var entries = functions.stream().map(f -> f.getEntryPoint().getOffset()).toList();
		monitor.setMessage("C6000 argument registers");
		var table = new C6000CalleeReads(program).run(entries, monitor);
		monitor.checkCancelled();
		int applied = 0;
		for (Function f : functions) {
			if (f.isThunk() || f.isExternal() || !(f.getSignatureSource() == SourceType.DEFAULT || ours(program, f))) continue;
			var s = table.get(f.getEntryPoint().getOffset());
			if (s == null || !s.known()) continue;
			try {
				var ps = parameters(program, s.uses());
				if (ours(program, f) && shape(f.getParameters()).equals(shape(ps.toArray(new Variable[0])))) continue;
				// a locked signature under the unknown convention gets the decompiler's warning: name the default
				String convention = Function.UNKNOWN_CALLING_CONVENTION_STRING.equals(f.getCallingConventionName()) ?
					program.getCompilerSpec().getDefaultCallingConvention().getName() : null;
				f.updateFunction(convention, null, ps, Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.ANALYSIS);
				mark(program).add(f.getEntryPoint(), shape(f.getParameters()));
				applied++;
			}
			catch (Exception e) {
				Msg.warn(C6000ArgumentAnalyzer.class, "C6000 Argument Registers> " + f.getEntryPoint() + ": " + e.getMessage());
			}
		}
		return applied;
	}

	private static ghidra.program.model.util.StringPropertyMap mark(Program program) throws Exception {
		var map = program.getUsrPropertyManager().getStringPropertyMap(MARK);
		return map != null ? map : program.getUsrPropertyManager().createStringPropertyMap(MARK);
	}

	/** Set by this analyzer and unchanged since: ANALYSIS, and the parameters it recorded. */
	private static boolean ours(Program program, Function f) {
		if (f.getSignatureSource() != SourceType.ANALYSIS) return false;
		var map = program.getUsrPropertyManager().getStringPropertyMap(MARK);
		return map != null && shape(f.getParameters()).equals(map.getString(f.getEntryPoint()));
	}

	private static String shape(Variable[] ps) {
		var out = new StringJoiner(",");
		for (var p : ps) out.add(p.getName() + ":" + p.getDataType().getName() + ":" + p.getLength());
		return out.toString();
	}

	/** One parameter per argument slot up to the last one used; 8 bytes where the slot's odd register is used too. */
	static List<Variable> parameters(Program program, long uses) throws Exception {
		int last = -1;
		for (int i = 0; i < C6000CalleeReads.ARGS.length; i++)
			if ((uses & (3L << C6000CalleeReads.ARGS[i])) != 0) last = i;
		var out = new ArrayList<Variable>();
		for (int i = 0; i <= last; i++) {
			DataType t = (uses & (2L << C6000CalleeReads.ARGS[i])) != 0 ? Undefined8DataType.dataType : Undefined4DataType.dataType;
			out.add(new ParameterImpl("param_" + (i + 1), t, program));
		}
		return out;
	}
}
