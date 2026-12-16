; ModuleID = 'flow_compare/src/t3fp_othercaller.c'
source_filename = "flow_compare/src/t3fp_othercaller.c"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

%struct._TREQ = type { [3 x %struct._TSET], i64 }
%struct._TSET = type { i32, [64 x i64] }
%struct._WDF_IO_QUEUE_CONFIG = type { ptr }
%struct._UNICODE_STRING = type { i16, i16, ptr }

@gT3FPOther = dso_local global %struct._TREQ zeroinitializer, align 8

; Function Attrs: noinline nounwind optnone uwtable
define dso_local void @T3FPUse(ptr noundef %0, i64 noundef %1, ptr noundef %2) #0 {
  %4 = alloca ptr, align 8
  %5 = alloca i64, align 8
  %6 = alloca ptr, align 8
  %7 = alloca i64, align 8
  store ptr %0, ptr %4, align 8
  store i64 %1, ptr %5, align 8
  store ptr %2, ptr %6, align 8
  store i64 0, ptr %7, align 8
  br label %8

8:                                                ; preds = %30, %3
  %9 = load i64, ptr %7, align 8
  %10 = load ptr, ptr %4, align 8
  %11 = getelementptr inbounds %struct._TREQ, ptr %10, i32 0, i32 0
  %12 = load i64, ptr %5, align 8
  %13 = getelementptr inbounds [3 x %struct._TSET], ptr %11, i64 0, i64 %12
  %14 = getelementptr inbounds %struct._TSET, ptr %13, i32 0, i32 0
  %15 = load i32, ptr %14, align 8
  %16 = zext i32 %15 to i64
  %17 = icmp ult i64 %9, %16
  br i1 %17, label %18, label %33

18:                                               ; preds = %8
  %19 = load ptr, ptr %4, align 8
  %20 = getelementptr inbounds %struct._TREQ, ptr %19, i32 0, i32 0
  %21 = load i64, ptr %5, align 8
  %22 = getelementptr inbounds [3 x %struct._TSET], ptr %20, i64 0, i64 %21
  %23 = getelementptr inbounds %struct._TSET, ptr %22, i32 0, i32 1
  %24 = load i64, ptr %7, align 8
  %25 = getelementptr inbounds [64 x i64], ptr %23, i64 0, i64 %24
  %26 = load i64, ptr %25, align 8
  %27 = load ptr, ptr %6, align 8
  %28 = load i64, ptr %7, align 8
  %29 = getelementptr inbounds i64, ptr %27, i64 %28
  store i64 %26, ptr %29, align 8
  br label %30

30:                                               ; preds = %18
  %31 = load i64, ptr %7, align 8
  %32 = add i64 %31, 1
  store i64 %32, ptr %7, align 8
  br label %8, !llvm.loop !6

33:                                               ; preds = %8
  ret void
}

; Function Attrs: noinline nounwind optnone uwtable
define dso_local i32 @T3FPProcess(ptr noundef %0, ptr noundef %1) #0 {
  %3 = alloca i32, align 4
  %4 = alloca ptr, align 8
  %5 = alloca ptr, align 8
  %6 = alloca ptr, align 8
  %7 = alloca i64, align 8
  %8 = alloca i32, align 4
  %9 = alloca i64, align 8
  %10 = alloca [64 x i64], align 16
  store ptr %0, ptr %4, align 8
  store ptr %1, ptr %5, align 8
  %11 = load ptr, ptr %4, align 8
  %12 = call i32 @WdfRequestRetrieveInputBuffer(ptr noundef %11, i64 noundef 1568, ptr noundef %6, ptr noundef %7)
  store i32 %12, ptr %8, align 4
  %13 = load i32, ptr %8, align 4
  %14 = icmp sge i32 %13, 0
  br i1 %14, label %17, label %15

15:                                               ; preds = %2
  %16 = load i32, ptr %8, align 4
  store i32 %16, ptr %3, align 4
  br label %21

17:                                               ; preds = %2
  %18 = load ptr, ptr %6, align 8
  %19 = getelementptr inbounds [64 x i64], ptr %10, i64 0, i64 0
  call void @T3FPUse(ptr noundef %18, i64 noundef 0, ptr noundef %19)
  %20 = getelementptr inbounds [64 x i64], ptr %10, i64 0, i64 0
  call void @T3FPUse(ptr noundef @gT3FPOther, i64 noundef 1, ptr noundef %20)
  store i32 0, ptr %3, align 4
  br label %21

21:                                               ; preds = %17, %15
  %22 = load i32, ptr %3, align 4
  ret i32 %22
}

declare i32 @WdfRequestRetrieveInputBuffer(ptr noundef, i64 noundef, ptr noundef, ptr noundef) #1

; Function Attrs: noinline nounwind optnone uwtable
define dso_local void @T3FPHandler(ptr noundef %0, ptr noundef %1, i64 noundef %2, i64 noundef %3, i64 noundef %4) #0 {
  %6 = alloca ptr, align 8
  %7 = alloca ptr, align 8
  %8 = alloca i64, align 8
  %9 = alloca i64, align 8
  %10 = alloca i64, align 8
  %11 = alloca i32, align 4
  %12 = alloca i64, align 8
  store ptr %0, ptr %6, align 8
  store ptr %1, ptr %7, align 8
  store i64 %2, ptr %8, align 8
  store i64 %3, ptr %9, align 8
  store i64 %4, ptr %10, align 8
  store i64 0, ptr %12, align 8
  %13 = load i64, ptr %10, align 8
  switch i64 %13, label %17 [
    i64 2237440, label %14
  ]

14:                                               ; preds = %5
  %15 = load ptr, ptr %7, align 8
  %16 = call i32 @T3FPProcess(ptr noundef %15, ptr noundef %12)
  store i32 %16, ptr %11, align 4
  br label %18

17:                                               ; preds = %5
  store i32 -1073741811, ptr %11, align 4
  br label %18

18:                                               ; preds = %17, %14
  ret void
}

; Function Attrs: noinline nounwind optnone uwtable
define dso_local i32 @T3FPInit(ptr noundef %0, ptr noundef %1) #0 {
  %3 = alloca ptr, align 8
  %4 = alloca ptr, align 8
  %5 = alloca %struct._WDF_IO_QUEUE_CONFIG, align 8
  %6 = alloca i32, align 4
  %7 = alloca %struct._UNICODE_STRING, align 8
  %8 = alloca %struct._UNICODE_STRING, align 8
  store ptr %0, ptr %3, align 8
  store ptr %1, ptr %4, align 8
  %9 = load ptr, ptr %3, align 8
  %10 = call i32 @WdfDeviceInitAssignName(ptr noundef %9, ptr noundef %7)
  store i32 %10, ptr %6, align 4
  %11 = load ptr, ptr %4, align 8
  %12 = call i32 @WdfDeviceCreateSymbolicLink(ptr noundef %11, ptr noundef %8)
  store i32 %12, ptr %6, align 4
  %13 = getelementptr inbounds %struct._WDF_IO_QUEUE_CONFIG, ptr %5, i32 0, i32 0
  store ptr @T3FPHandler, ptr %13, align 8
  %14 = load i32, ptr %6, align 4
  ret i32 %14
}

declare i32 @WdfDeviceInitAssignName(ptr noundef, ptr noundef) #1

declare i32 @WdfDeviceCreateSymbolicLink(ptr noundef, ptr noundef) #1

attributes #0 = { noinline nounwind optnone uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #1 = { "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }

!llvm.module.flags = !{!0, !1, !2, !3, !4}
!llvm.ident = !{!5}

!0 = !{i32 1, !"wchar_size", i32 4}
!1 = !{i32 8, !"PIC Level", i32 2}
!2 = !{i32 7, !"PIE Level", i32 2}
!3 = !{i32 7, !"uwtable", i32 2}
!4 = !{i32 7, !"frame-pointer", i32 2}
!5 = !{!"Ubuntu clang version 18.1.3 (1ubuntu1)"}
!6 = distinct !{!6, !7}
!7 = !{!"llvm.loop.mustprogress"}
