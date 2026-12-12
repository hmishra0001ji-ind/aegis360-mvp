p='app/main.py'
t=open(p,encoding='utf-8').read()
t=t.replace(
"from .services.real_runners import run_all_real_tests",
"from .services.real_runners import run_all_real_tests\nfrom .services.coverage import run_coverage"
)
old='''@app.post("/ci/gate")
def ci_gate(payload: CiGateIn, session: Session = Depends(get_session)):
    findings = session.exec(select(Finding).where(Finding.project_id == payload.project_id)).all()
    statuses = [f.status for f in findings]
    decision = gate_decision(statuses)
    pass_count = sum(1 for s in statuses if s == "PASS")
    if decision["decision"] == "PASS" and pass_count < payload.min_pass_count:
        decision = {"decision": "BLOCK", "reason": f"not enough PASS findings ({pass_count}/{payload.min_pass_count})"}
    return {"project_id": payload.project_id, "version": payload.version, "statuses": statuses, **decision}'''
new=old + '''

@app.post("/coverage/run")
def coverage_run(project_id: int, request: Request, session: Session = Depends(get_session)):
    require_admin(request, session)
    project = session.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    return run_coverage(session, project_id)'''
if old not in t:
    print('NOT FOUND')
else:
    open(p,'w',encoding='utf-8').write(t.replace(old,new))
    print('patched')
