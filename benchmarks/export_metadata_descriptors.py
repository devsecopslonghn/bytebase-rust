#!/usr/bin/env python3
"""Export deterministic metadata descriptors from pinned generated Go definitions."""
import argparse
import hashlib
from pathlib import Path
import subprocess
import tempfile
from verify_http import PIN

PROGRAM=r'''package main
import ("os";metadatapb "github.com/bytebase/omni/metadata";"encoding/json";"sort";"google.golang.org/protobuf/proto";"google.golang.org/protobuf/reflect/protodesc";"google.golang.org/protobuf/reflect/protoreflect";"google.golang.org/protobuf/types/descriptorpb";v1 "github.com/bytebase/bytebase/backend/generated-go/v1";storepb "github.com/bytebase/bytebase/backend/generated-go/store")
func main(){files:=map[string]*descriptorpb.FileDescriptorProto{};var add func(protoreflect.FileDescriptor);add=func(f protoreflect.FileDescriptor){if _,ok:=files[f.Path()];ok{return};files[f.Path()]=protodesc.ToFileDescriptorProto(f);for i:=0;i<f.Imports().Len();i++{add(f.Imports().Get(i).FileDescriptor)}}
for _,m:=range []proto.Message{&v1.AuditData{},&v1.Setting{},&storepb.SelfHostSampleInstanceSetupPayload{},&metadatapb.DatabaseSchemaMetadata{},&storepb.DatabaseMetadata{},&storepb.Instance{},&storepb.RolePermissions{},&storepb.Project{},&storepb.ProjectWebhook{},&storepb.IdentityProviderConfig{},&storepb.WorkspacePayload{},&storepb.SubscriptionPayload{},&storepb.AuditLog{},&storepb.ServerConfigPayload{},&storepb.UserProfile{},&storepb.MFAConfig{},&storepb.IamPolicy{},&storepb.GroupPayload{},&storepb.WorkloadIdentityConfig{},&storepb.PlanConfig{},&storepb.Issue{},&storepb.Task{},&storepb.TaskRunResult{},&storepb.TaskRunLog{},&storepb.Signal{},&storepb.AccessGrantPayload{}}{add(m.ProtoReflect().Descriptor().ParentFile())}
names:=[]string{};for name:=range files{names=append(names,name)};sort.Strings(names);set:=&descriptorpb.FileDescriptorSet{};for _,name:=range names{set.File=append(set.File,files[name])};b,err:=proto.MarshalOptions{Deterministic:true}.Marshal(set);if err!=nil{panic(err)};if err:=os.WriteFile(os.Args[1],b,0644);err!=nil{panic(err)};manifest,_:=json.MarshalIndent(names,"","  ");if err:=os.WriteFile(os.Args[1]+".files.json",append(manifest,byte(10)),0644);err!=nil{panic(err)}}
'''

def export(source,go,output):
    source=source.resolve()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()==PIN
    subprocess.run(['git','diff','--exit-code',PIN,'--','backend/generated-go/store','proto/store','go.mod'],cwd=source,check=True)
    with tempfile.TemporaryDirectory(prefix='bytebase-descriptors-') as folder:
        root=Path(folder)
        (root/'main.go').write_text(PROGRAM)
        (root/'go.mod').write_text(f'module metadata-descriptors\ngo 1.27.5\nrequire github.com/bytebase/bytebase v0.0.0\nreplace github.com/bytebase/bytebase => {source}\n')
        subprocess.run([go,'run','-trimpath','-mod=mod','.',str(output.resolve())],cwd=root,check=True)


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--source',required=True,type=Path);parser.add_argument('--go',default='go');parser.add_argument('--check',action='store_true');args=parser.parse_args()
    target=Path('proto/metadata-descriptors.bin')
    if args.check:
        with tempfile.TemporaryDirectory() as folder:
            regenerated=Path(folder)/'metadata.bin';export(args.source,args.go,regenerated)
            assert target.read_bytes()==regenerated.read_bytes(),'descriptor drift'
            assert Path(str(target)+'.files.json').read_bytes()==Path(str(regenerated)+'.files.json').read_bytes(),'descriptor manifest drift'
    else: export(args.source,args.go,target)
    print('sha256',hashlib.sha256(target.read_bytes()).hexdigest())
if __name__=='__main__':main()
