// vkclear.c - a GPU buffer fill and an image clear read back on the first non-CPU Vulkan device, to check a GPU is really driven
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vulkan/vulkan.h>

#define CK(x) do { VkResult r_ = (x); if (r_ != VK_SUCCESS) { printf("vkclear: %s failed: %d\n", #x, (int)r_); return 1; } } while (0)

static int find_type(VkPhysicalDevice pd, uint32_t bits, VkMemoryPropertyFlags want)
{
	VkPhysicalDeviceMemoryProperties mp;

	vkGetPhysicalDeviceMemoryProperties(pd, &mp);
	for (uint32_t i = 0; i < mp.memoryTypeCount; i++)
		if ((bits & (1u << i)) && (mp.memoryTypes[i].propertyFlags & want) == want)
			return (int)i;
	return -1;
}

int main(void)
{
	VkApplicationInfo ai = { .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO, .apiVersion = VK_API_VERSION_1_1 };
	VkInstanceCreateInfo ici = { .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, .pApplicationInfo = &ai };
	VkInstance inst;
	VkPhysicalDevice pds[8], pd = NULL;
	uint32_t n = 8;
	VkPhysicalDeviceProperties props;
	const uint32_t W = 64, H = 64, N = 1 << 16;
	float prio = 1;

	CK(vkCreateInstance(&ici, NULL, &inst));
	CK(vkEnumeratePhysicalDevices(inst, &n, pds));
	for (uint32_t i = 0; i < n; i++) {
		vkGetPhysicalDeviceProperties(pds[i], &props);
		printf("vkclear: device %u: %s\n", i, props.deviceName);
		if (!pd && props.deviceType != VK_PHYSICAL_DEVICE_TYPE_CPU)
			pd = pds[i];
	}
	if (!pd) {
		printf("vkclear: no GPU device\n");
		return 1;
	}
	vkGetPhysicalDeviceProperties(pd, &props);
	printf("vkclear: using %s\n", props.deviceName);

	uint32_t qn = 8, qf = 0;
	VkQueueFamilyProperties qp[8];
	vkGetPhysicalDeviceQueueFamilyProperties(pd, &qn, qp);
	for (; qf < qn; qf++)
		if (qp[qf].queueFlags & VK_QUEUE_GRAPHICS_BIT)
			break;
	VkDeviceQueueCreateInfo qi = { .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, .queueFamilyIndex = qf,
	                               .queueCount = 1, .pQueuePriorities = &prio };
	VkDeviceCreateInfo dci = { .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, .queueCreateInfoCount = 1, .pQueueCreateInfos = &qi };
	VkDevice dev;
	VkQueue q;
	CK(vkCreateDevice(pd, &dci, NULL, &dev));
	vkGetDeviceQueue(dev, qf, 0, &q);

	// a device-local buffer filled by the GPU, an image cleared by it, both copied to one host-visible buffer
	VkBufferCreateInfo bci = { .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, .size = N * 4,
	    .usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT | VK_BUFFER_USAGE_TRANSFER_SRC_BIT, .sharingMode = VK_SHARING_MODE_EXCLUSIVE };
	VkBuffer src, dst;
	CK(vkCreateBuffer(dev, &bci, NULL, &src));
	bci.size = N * 4 + W * H * 4;
	CK(vkCreateBuffer(dev, &bci, NULL, &dst));
	VkImageCreateInfo ici2 = { .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO, .imageType = VK_IMAGE_TYPE_2D,
	    .format = VK_FORMAT_R8G8B8A8_UNORM, .extent = { W, H, 1 }, .mipLevels = 1, .arrayLayers = 1,
	    .samples = VK_SAMPLE_COUNT_1_BIT, .tiling = VK_IMAGE_TILING_OPTIMAL,
	    .usage = VK_IMAGE_USAGE_TRANSFER_DST_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT, .initialLayout = VK_IMAGE_LAYOUT_UNDEFINED };
	VkImage img;
	CK(vkCreateImage(dev, &ici2, NULL, &img));

	VkMemoryRequirements mr;
	VkDeviceMemory smem, dmem, imem;
	vkGetBufferMemoryRequirements(dev, src, &mr);
	VkMemoryAllocateInfo mai = { .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, .allocationSize = mr.size,
	    .memoryTypeIndex = find_type(pd, mr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT) };
	CK(vkAllocateMemory(dev, &mai, NULL, &smem));
	CK(vkBindBufferMemory(dev, src, smem, 0));
	vkGetBufferMemoryRequirements(dev, dst, &mr);
	mai.allocationSize = mr.size;
	mai.memoryTypeIndex = find_type(pd, mr.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
	CK(vkAllocateMemory(dev, &mai, NULL, &dmem));
	CK(vkBindBufferMemory(dev, dst, dmem, 0));
	vkGetImageMemoryRequirements(dev, img, &mr);
	mai.allocationSize = mr.size;
	mai.memoryTypeIndex = find_type(pd, mr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
	CK(vkAllocateMemory(dev, &mai, NULL, &imem));
	CK(vkBindImageMemory(dev, img, imem, 0));

	VkCommandPoolCreateInfo pci = { .sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, .queueFamilyIndex = qf };
	VkCommandPool pool;
	CK(vkCreateCommandPool(dev, &pci, NULL, &pool));
	VkCommandBufferAllocateInfo cai = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, .commandPool = pool,
	    .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY, .commandBufferCount = 1 };
	VkCommandBuffer cb;
	CK(vkAllocateCommandBuffers(dev, &cai, &cb));
	VkCommandBufferBeginInfo cbi = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO };
	CK(vkBeginCommandBuffer(cb, &cbi));

	vkCmdFillBuffer(cb, src, 0, N * 4, 0xdeadbeef);
	VkBufferMemoryBarrier bb = { .sType = VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER, .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
	    .dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT, .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
	    .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED, .buffer = src, .size = VK_WHOLE_SIZE };
	vkCmdPipelineBarrier(cb, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, NULL, 1, &bb, 0, NULL);
	VkBufferCopy bc = { .size = N * 4 };
	vkCmdCopyBuffer(cb, src, dst, 1, &bc);

	VkImageSubresourceRange sr = { VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1 };
	VkImageMemoryBarrier ib = { .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, .dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
	    .oldLayout = VK_IMAGE_LAYOUT_UNDEFINED, .newLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
	    .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED, .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED, .image = img, .subresourceRange = sr };
	vkCmdPipelineBarrier(cb, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, NULL, 0, NULL, 1, &ib);
	VkClearColorValue cc = { .float32 = { 1.0f, 0.5f, 0.0f, 1.0f } };
	vkCmdClearColorImage(cb, img, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &cc, 1, &sr);
	ib.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT, ib.dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT;
	ib.oldLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, ib.newLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
	vkCmdPipelineBarrier(cb, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, NULL, 0, NULL, 1, &ib);
	VkBufferImageCopy ic = { .bufferOffset = N * 4, .imageSubresource = { VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1 }, .imageExtent = { W, H, 1 } };
	vkCmdCopyImageToBuffer(cb, img, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, dst, 1, &ic);
	CK(vkEndCommandBuffer(cb));

	VkFenceCreateInfo fci = { .sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO };
	VkFence fence;
	CK(vkCreateFence(dev, &fci, NULL, &fence));
	VkSubmitInfo si = { .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO, .commandBufferCount = 1, .pCommandBuffers = &cb };
	CK(vkQueueSubmit(q, 1, &si, fence));
	CK(vkWaitForFences(dev, 1, &fence, VK_TRUE, 5000000000ull));

	uint32_t *px;
	CK(vkMapMemory(dev, dmem, 0, VK_WHOLE_SIZE, 0, (void **)&px));
	size_t bad = 0, badi = 0;
	for (uint32_t i = 0; i < N; i++)
		bad += px[i] != 0xdeadbeef;
	for (uint32_t i = 0; i < W * H; i++)
		badi += px[N + i] != 0xff0080ffu && px[N + i] != 0xff007fffu;
	printf("vkclear: fill %u words, %zu bad; clear %u pixels, %zu bad (first 0x%08x)\n", N, bad, W * H, badi, px[N]);
	printf("vkclear: %s\n", bad == 0 && badi == 0 ? "ok" : "FAILED");
	return bad != 0 || badi != 0;
}
