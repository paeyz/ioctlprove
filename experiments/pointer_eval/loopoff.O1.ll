; ModuleID = 'experiments/pointer_eval/loopoff.c'
source_filename = "experiments/pointer_eval/loopoff.c"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

; Function Attrs: nounwind uwtable
define dso_local void @Pull(ptr noundef %buffer, i64 noundef %bufferLength) local_unnamed_addr #0 {
entry:
  %cmp5.not = icmp eq i64 %bufferLength, 0
  br i1 %cmp5.not, label %while.end, label %while.body

while.body:                                       ; preds = %entry, %while.body
  %offset.06 = phi i64 [ %add, %while.body ], [ 0, %entry ]
  %add.ptr = getelementptr inbounds i8, ptr %buffer, i64 %offset.06
  %call = tail call i64 @NextRecordSize(ptr noundef %add.ptr) #2
  tail call void @Consume(ptr noundef %add.ptr, i64 noundef %call) #2
  %add = add i64 %call, %offset.06
  %cmp = icmp ult i64 %add, %bufferLength
  br i1 %cmp, label %while.body, label %while.end, !llvm.loop !5

while.end:                                        ; preds = %while.body, %entry
  ret void
}

declare i64 @NextRecordSize(ptr noundef) local_unnamed_addr #1

declare void @Consume(ptr noundef, i64 noundef) local_unnamed_addr #1

attributes #0 = { nounwind uwtable "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #1 = { "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #2 = { nounwind }

!llvm.module.flags = !{!0, !1, !2, !3}
!llvm.ident = !{!4}

!0 = !{i32 1, !"wchar_size", i32 4}
!1 = !{i32 8, !"PIC Level", i32 2}
!2 = !{i32 7, !"PIE Level", i32 2}
!3 = !{i32 7, !"uwtable", i32 2}
!4 = !{!"Ubuntu clang version 18.1.3 (1ubuntu1)"}
!5 = distinct !{!5, !6, !7}
!6 = !{!"llvm.loop.mustprogress"}
!7 = !{!"llvm.loop.unroll.disable"}
